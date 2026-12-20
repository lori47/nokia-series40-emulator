import struct, sys, collections, re
from unicorn import *
from unicorn.arm_const import *
from common import image, parse, BASE

_, MCUSW = image("MCUSW")
regions = parse()
def largest(name):
    rs=[r for r in regions if r[0]==name]; return max(rs,key=lambda r:len(r[2]))

def build_tags(cfg):
    # image table at cfg['imgtab'], entries 0x20: offset-from-table, size, ?, ?, ?, name[12]
    table=b""
    for name,addr,size in cfg['images']:
        e=struct.pack("<IIIII", (addr-cfg['imgtab'])&0xffffffff, size,0,0,0)+name.encode().ljust(12,b'\0')
        assert len(e)==0x20; table+=e
    table+=bytes([0]*0x14+[0xff]+[0]*0xb)
    tags=b""
    def tag(ty,payload):
        nonlocal tags
        tags+=struct.pack("<II",ty,8+4*len(payload))+b"".join(struct.pack("<I",x&0xffffffff) for x in payload)
    for ty,payload in cfg['tags']:
        if payload=="IMGTAB": payload=[cfg['imgtab']]
        tag(ty,payload)
    tag(2,[])
    return tags,table

def run(cfg, max_insns=2000000, verbose=True):
    uc=Uc(UC_ARCH_ARM, UC_MODE_ARM)
    # ARM926EJ-S-ish: set CPU model if available
    try: uc.ctl_set_cpu_model(UC_CPU_ARM_926)
    except Exception as e: print("cpu model",e)
    mapped=[]
    def mapr(addr,size,perms=UC_PROT_ALL):
        addr&=~0xfff; size=(size+0xfff)&~0xfff
        for a,s in mapped:
            if addr<a+s and a<addr+size: return False
        uc.mem_map(addr,size,perms); mapped.append((addr,size)); return True
    # physical map
    for a,s in [(0,0x4000000),(0x4000000,0x4000000),(0x8000000,0x100000),(0x14000000,0x100000),
                (0x20000000,0x200000),(0x40000000,0x100000),(0x18000000,0x2000000),(0x80000000,0x2000000),
                (0xf0000000,0x2000000),(0xffff0000,0x10000)]:
        mapr(a,s)
    uc.mem_write(0,b'\xff'*0x4000000)  # erased NOR = 0xFF
    # NOR partitions at flash offsets (PA 0)
    for name,addr,data in regions:
        pass
    # largest copy of each named + unnamed regions (TOC etc) at flash addr; also PPM/content files
    seen={}
    for name,addr,data in regions:
        key=(name,addr)
        if key not in seen or len(data)>len(seen[key][2]): seen[key]=(name,addr,data)
    for name,addr,data in seen.values():
        uc.mem_write(addr,bytes(data))
    for path in [os.environ.get("RM561_PPM","rm561.ppm"),
                 os.environ.get("RM561_IMAGE","rm561.image")]:
        import os
        for name,addr,data in parse(os.path.expanduser(path)):
            uc.mem_write(addr,bytes(data))
    # MCUSW XIP at VA/PA f0100000
    uc.mem_write(BASE,MCUSW)
    mapr(0x30000000,0x2000000); uc.mem_write(0x30100000,MCUSW)
    # Also place small images in RAM if cfg says (image table pointing there)
    for name,addr,size in cfg['images']:
        if name in ("PASUBTOC","PAPUBKEYS","NOLO","PRIMAPP","UPDAPP","NOR_DATA_CF"):
            if name=="NOR_DATA_CF":
                uc.mem_write(addr,bytes(uc.mem_read(0x592c0,size)))
            else:
                r=largest(name); uc.mem_write(addr,bytes(r[2][:size]))
    tags,table=build_tags(cfg)
    uc.mem_write(cfg['bootinfo'],tags)
    uc.mem_write(cfg['imgtab'],table)
    if cfg.get('magic_top'):
        # write magic at tag5 end-0x1800 PA
        uc.mem_write(cfg['magic_top'],struct.pack("<I",0x067308ca))
    state={'n':0,'last':collections.deque(maxlen=600),'pc_hist':collections.Counter(),
           'mmio':collections.Counter(),'unmapped':[],'logs':[],'asserts':[],'stop':None,
           'reads':collections.Counter(),'writes':collections.Counter(),
           # I2C controller PA 0x20032200 (env I2C=1): +8 W1C status,
           # +4 mask, +0x18 len, +0x1c data, +0x24 ctrl, +0x2c slave.
           # Without this, init's status-clear write 0x3f reads back
           # forever and every HAL submit returns busy(2): LED-driver
           # client f011cbbc retries 30x then hw_reset(13) lr f011cc4b.
           'i2c':{'status':0,'mask':0,'slave':0,'len':0,'ctrl':0,'queue':[],
                  'due':0,'regs':{},'tx':[],'rx_ptr':0,'rx_idx':0,'n':0},
           # INTC (env INTC_MASK=1 model / INTC_TRACE=1 audit, default
           # off): VA ffc00000 PA 0x40000000 per-IRQ bank (+8 pending
           # num, +0xc/+0x10 write-irq strobes, +0x20 select, +0x24
           # state 2=IRQ/6=FIQ, +0x2c state read; ffc00040 = FIQ bank),
           # VA ffc00080 PA 0x40000080 global control (+4=5 init,
           # +8 write1 = MASK ALL f02a95be via critical-enter
           # f02d5a52 / scheduler-entry f02d5a62, +0xc write1 =
           # UNMASK f02a95b6 via f02d5a5a, +0x10 write0 f02a95fe,
           # +0x14/+0x18 write1 around irqreg config, +0x1c write0).
           # Ack/trace VA ffb00800/ffb01000 PA 0x20100800/0x20101000.
           # Without the mask, harness timer IRQ lands inside the
           # scheduler/semwait critical section (CPSR I-bit clear,
           # INTC masked) and the IRQ return frame is overwritten
           # by scheduler re-entry -> INTR4 394300967 (see report).
           'intc':{'masked':False,'mask_w':0,'unmask_w':0,
                   'mask_nested':0,'unmask_unmasked':0,
                   'first_mask':None,'first_unmask':None,
                   'last_mask':None,'last_unmask':None,
                   'tmr_defer':0,'tmr_defer_blocks':0,'tmr_defer_max':0,
                   'i2c_defer_blocks':0,'inject_masked':0,
                   'inject_masked_first':None,'agg':{}}}
    def read_cstr(addr,limit=200):
        out=b""
        try:
            for i in range(limit):
                c=uc.mem_read(addr+i,1)
                if c==b'\0': break
                out+=c
        except Exception: pass
        return out.decode('latin1')
    def hook_block(uc,address,size,data):
        for pa,data_bytes in state.pop('nor_pending',[]):
            uc.mem_write(pa,data_bytes)
        state['blocks']+=1; state['approx']+=size//2; state['n']=state['approx']
        # PPM_PTE=1 (imported-other-Muse verify, env-gated, default off):
        # NOR XIP VA f0000000=flash+0x40000, so PPM flash 0x1520000 is
        # VA f14e0000 and IMAGE flash 0x2160000 is VA f2120000, but L1
        # entries there are no-access placeholders (image table lacks
        # PPM/IMAGE). At PPM_PTE_AT (default 74M) write section entries
        # f1400000..f1900000->PA 0x1440000.. and f2100000..f2b00000->
        # PA 0x2140000.., cloning attrs from the MCUSW f0100000 entry.
        import os as _pte_os
        if _pte_os.environ.get('PPM_PTE') and not state.get('ppm_pte_done') \
                and state['approx']>=int(_pte_os.environ.get('PPM_PTE_AT','74000000')):
            state['ppm_pte_done']=True
            _l1=0x18000000
            _attrs=int.from_bytes(uc.mem_read(_l1+0xf01*4,4),'little')&0xfffff
            for _va,_pa in [(0xf1400000+i*0x100000,0x1440000+i*0x100000) for i in range(6)] \
                    +[(0xf2100000+i*0x100000,0x2140000+i*0x100000) for i in range(11)]:
                uc.mem_write(_l1+((_va>>20)*4),struct.pack('<I',_pa|_attrs))
            print(f"[{state['approx']}] PPM_PTE L1 sections f14-f19->PA1440000.. f21-f2b->PA2140000.. attrs={_attrs:#x}")
        if state['approx']//10000000>state.get('sampled',0):
            state['sampled']=state['approx']//10000000
            print(f"[{state['approx']}] SAMPLE pc={address:#010x} sp={uc.reg_read(UC_ARM_REG_SP):#010x} lr={uc.reg_read(UC_ARM_REG_LR):#010x} mmioR={[(hex(k[1]),v) for k,v in state['reads'].most_common(5)]} mmioW={[(hex(k[1]),v) for k,v in state['writes'].most_common(5)]}")
            if __import__('os').environ.get('SNAP'):
                def _xlate(va):
                    l1=int.from_bytes(uc.mem_read(0x18000000+((va>>20)*4),4),'little')
                    if l1&3==2: return (l1&~0xfffff)|(va&0xfffff)
                    if l1&3==1:
                        e=int.from_bytes(uc.mem_read((l1&~0x3ff)+(((va>>12)&0xff)*4),4),'little'); return (e&~0xfff)|(va&0xfff)
                    if l1&3==3:
                        e=int.from_bytes(uc.mem_read((l1&~0xfff)+(((va>>10)&0x3ff)*4),4),'little'); return (e&~0x3ff)|(va&0x3ff)
                    return va
                def _rd(va,n):
                    try: return uc.mem_read(_xlate(va),n).hex()
                    except Exception as e: return str(e)
                print(f"  SNAP aba0={_rd(0xd80aaba0,16)} sleepflags8d44={_rd(0xd80a8d44,4)} tmrstateb158={_rd(0xd80ab158,40)} nextwakebebc={_rd(0xd80abebc,4)} lcd={len(state.get('lcd',[]))} tmr_w={state.get('tmr_writes',0)} tmr_fire={state.get('tmr_fires',0)} freecnt={state.get('timer',0)}")
        if state['approx']>=max_insns:
            state['stop']='insn_limit'; uc.emu_stop()
        import os as _os
        _intc_masked = bool(_os.environ.get('INTC_MASK')
                            and state['intc']['masked'])
        _tmr_due = None; _tmr_ch_due = None
        if _os.environ.get('TIMER'):
            for _addr,_ch in state.get('tmr_ch',{}).items():
                if _ch.get('deadline') and state['approx']>=_ch['deadline']:
                    if _intc_masked:
                        # INTC_MASK: IRQ pends in INTC while globally
                        # masked; keep deadline, deliver on unmask.
                        _ic2=state['intc']
                        _ic2['tmr_defer_blocks']+=1
                        if not _ch.get('intc_deferred'):
                            _ch['intc_deferred']=True
                            _ic2['tmr_defer']+=1
                            if _ic2['tmr_defer']<=5:
                                print(f"[{state['approx']}] INTC defer TIMER IRQ{_ch['irq']} (masked since {_ic2['last_mask']}) pc={address:#010x}")
                        break
                    _tmr_due=_ch['irq']; _tmr_ch_due=_ch
                    if _ch.pop('intc_deferred',None):
                        _late=state['approx']-_ch['deadline']
                        state['intc']['tmr_defer_max']=max(
                            state['intc']['tmr_defer_max'],_late)
                    # TIMER_PENDING=1: keep deadline until IRQ actually
                    # injected (HW pends it while CPSR I-bit set); default
                    # old behaviour clears it here even if I-bit blocks.
                    if not _os.environ.get('TIMER_PENDING'): _ch['deadline']=0
                    break
        _i2c_due=None
        if _os.environ.get('I2C') and not _tmr_due:
            _ic=state['i2c']
            # I2C_IMPORTED=1: deliver next event only after driver W1C-
            # cleared previous status (imported i2c_model gate).
            # I2C_SLAVE10_FORCE_DONE=1 (harness experiment, default off):
            # bypass that gate for slave 0x10 events. Needed because
            # camera xfer#44's 0x8008 was popped+status-set while CPSR
            # I-bit was set (timer IRQ 128.680M), requeued by the IRQ
            # inject path below, and then this gate deadlocked its
            # redelivery (status nonzero, driver never saw/cleared it),
            # so the final 0x04 never delivered either.
            _force_done=bool(_os.environ.get('I2C_SLAVE10_FORCE_DONE')
                             and _ic['slave']==0x10 and _ic['queue'])
            # I2C_PEND=1 (general fix, default off): pend the event
            # while CPSR I-bit is set instead of popping it and ORing
            # its bits into status first. The old order deadlocked
            # under I2C_IMPORTED: the inject path below requeued the
            # event, but redelivery is gated on status==0 and the
            # driver could never W1C-clear bits it was never IRQed
            # for (camera xfer#44 0x8008, any slave can hit this).
            # With I2C_PEND the queue/status/due stay untouched until
            # the event is actually injectable, then pop+OR+inject
            # happen in the same block; cf. TIMER_PENDING above.
            _i2c_pend=bool(_os.environ.get('I2C_PEND'))
            if _ic['queue'] and state['approx']>=_ic['due'] and not (
                    _os.environ.get('I2C_IMPORTED') and _ic['status']
                    and not _force_done):
                if _intc_masked:
                    # INTC_MASK: IRQ123 also pends while masked.
                    state['intc']['i2c_defer_blocks']+=1
                elif _i2c_pend and (uc.reg_read(UC_ARM_REG_CPSR)&0x80):
                    _pend_key=(_ic['n'],_ic['queue'][0],_ic['due'],
                               len(_ic['queue']))
                    if _ic.get('pend_for')!=_pend_key:
                        _ic['pend_for']=_pend_key
                        _ic['pends']=_ic.get('pends',0)+1
                        print(f"[{state['approx']}] I2C PEND IRQ123 event={_ic['queue'][0]:#x} slave={_ic['slave']:#x} len={_ic['len']} status={_ic['status']:#x} queue={[hex(q) for q in _ic['queue']]} pends={_ic['pends']} (CPSR I set; not popped)")
                else:
                    _ic['pend_for']=None
                    _i2c_due=_ic['queue'].pop(0); _ic['status']|=_i2c_due
                    if _os.environ.get('I2C_IMPORTED') and _i2c_due==0x04:
                        _ic['ctrl']&=~1  # HW clears start bit0 on completion
                    _ic['due']=state['approx']+int(__import__('os').environ.get('I2C_IRQ_DELAY','20000'))
                    try: uc.mem_write(0x20032208,struct.pack('<I',_ic['status']))
                    except Exception: pass
                    print(f"[{state['approx']}] I2C IRQ123 status={_ic['status']:#x} slave={_ic['slave']:#x} len={_ic['len']}")
        if (_os.environ.get('IRQ') and state['approx']>int(_os.environ.get('IRQ_START','60000000')) and state['approx']-state.get('last_irq',0)>int(_os.environ.get('IRQ_EVERY','200000'))) or _tmr_due or _i2c_due:
            cpsr=uc.reg_read(UC_ARM_REG_CPSR)
            if (cpsr&0x80) and _i2c_due:
                state['i2c']['queue'].insert(0,_i2c_due); state['i2c']['due']=state['approx']+2000
                if _os.environ.get('I2C_PEND'):
                    # Unreachable with I2C_PEND (pop is gated on I-bit
                    # clear in the same block), but keep the invariant
                    # if this path is ever reached: a requeued event
                    # must not leave its bits set in status, or the
                    # I2C_IMPORTED gate deadlocks its redelivery.
                    state['i2c']['status']&=~_i2c_due
                    try: uc.mem_write(0x20032208,struct.pack('<I',state['i2c']['status']))
                    except Exception: pass
            if not (cpsr&0x80):
                if state['intc']['masked'] and (_tmr_due or _i2c_due):
                    _ic2=state['intc']; _ic2['inject_masked']+=1
                    if _ic2['inject_masked_first'] is None:
                        _ic2['inject_masked_first']=(state['approx'],address)
                        print(f"[{state['approx']}] INTC AUDIT inject while masked irq={_tmr_due or 123} pc={address:#010x} last_mask={_ic2['last_mask']}")
                if _tmr_ch_due is not None: _tmr_ch_due['deadline']=0
                state['last_irq']=state['approx']
                _nums=[_tmr_due] if _tmr_due else ([123] if _i2c_due else [int(x) for x in _os.environ.get('IRQNUMS','44').split(',')])
                if _tmr_due:
                    state['tmr_fires']=state.get('tmr_fires',0)+1
                    if state['tmr_fires']<=10 or state['tmr_fires']%100==0: print(f"[{state['approx']}] TIMER IRQ{_tmr_due} fire #{state['tmr_fires']}")
                state['irq_idx']=state.get('irq_idx',0)+1
                state['irq_pending']=_nums[state['irq_idx']%len(_nums)]
                # manual IRQ entry: SPSR_irq=CPSR, LR_irq=PC+4, mode IRQ, I=1, PC=vector
                pc=address
                if not state.get('irq_logged'):
                    state['irq_logged']=1
                    def xlate(va):
                        l1=int.from_bytes(uc.mem_read(0x18000000+((va>>20)*4),4),'little')
                        print('L1',hex(va),hex(l1))
                        if l1&3==2: return (l1&~0xfffff)|(va&0xfffff)
                        if l1&3==1:
                            e=int.from_bytes(uc.mem_read((l1&~0x3ff)+(((va>>12)&0xff)*4),4),'little')
                            return (e&~0xfff)|(va&0xfff) if e&3 else None
                        if l1&3==3:
                            e=int.from_bytes(uc.mem_read((l1&~0xfff)+(((va>>10)&0x3ff)*4),4),'little')
                            print('L2',hex(va),hex(e))
                            return (e&~0xfff)|(va&0xfff) if e&3 else None
                        return None
                    for va in (0xffff0000,0xffff0018,0xffc00008,0xffb01000):
                        pa=xlate(va)
                        try: print('VEC',hex(va),'pa',hex(pa) if pa else pa,uc.mem_read(pa,32).hex() if pa else '')
                        except Exception as e: print('VEC',hex(va),'err',e)
                uc.reg_write(UC_ARM_REG_CPSR,(cpsr&~0x3f)|0x12|0x80)
                try: uc.reg_write(UC_ARM_REG_SPSR,cpsr)
                except Exception as e: print('spsr err',e)
                uc.reg_write(UC_ARM_REG_LR,pc+4)
                uc.reg_write(UC_ARM_REG_PC,0xffff0018)
                print(f"[{state['approx']}] IRQ inject from pc={pc:#010x} cpsr={cpsr:#x}")
    state['blocks']=0; state['approx']=0
    def hook_code(uc,address,size,data):
        state['n']=state['approx']; state['last'].append(address)
        if state['n']%1000==0: state['pc_hist'][address]+=1
        a=address&~1
        if a==BASE+0x27ee: # logger
            r0=uc.reg_read(UC_ARM_REG_R0); r1=uc.reg_read(UC_ARM_REG_R1)
            args=[uc.reg_read(r) for r in (UC_ARM_REG_R2,UC_ARM_REG_R3)]
            sp=uc.reg_read(UC_ARM_REG_SP)
            try: args+=list(struct.unpack("<4I",uc.mem_read(sp,16)))
            except Exception: pass
            fmt=read_cstr(r1)
            msg=fmt
            # crude % substitution
            ai=0
            def repl(m):
                nonlocal ai
                spec=m.group(0)
                if spec=='%%': return '%'
                if ai>=len(args): return spec
                v=args[ai]; ai+=1
                if spec.endswith('s'): return read_cstr(v,80)
                if 'X' in spec or 'x' in spec: return format(v,'08x' if '08' in spec else 'x')
                if spec.endswith(('d','i')): return str(struct.unpack('<i',struct.pack('<I',v))[0])
                return str(v)
            msg=re.sub(r'%[-+0-9.*]*(?:l{0,2}[diuxXs]|%)',repl,fmt)
            state['logs'].append((state['n'],r0,msg))
            if verbose: print(f"[{state['n']}] LOG ch={r0:#x} {msg}")
        if a==BASE+0x26e0:
            lr=uc.reg_read(UC_ARM_REG_LR)
            state['asserts'].append((state['n'],lr))
            if verbose: print(f"[{state['n']}] ASSERT called from LR={lr:#010x}")
        if a==BASE+0x37a2:
            pa=uc.reg_read(UC_ARM_REG_R0); sz=uc.reg_read(UC_ARM_REG_R1); va=uc.reg_read(UC_ARM_REG_R2); at=uc.reg_read(UC_ARM_REG_R3)
            try: atw=struct.unpack("<I",uc.mem_read(at,4))[0]
            except Exception: atw=None
            state.setdefault('maps',[]).append((pa,sz,va,atw))
            if verbose: print(f"[{state['n']}] MAP pa={pa:#010x} size={sz:#x} va={va:#010x} attrs={atw}")
        if a>BASE+0x10000 and not state.get('left_bse'):
            state['left_bse']=(state['n'],a,uc.reg_read(UC_ARM_REG_LR))
            print(f"[{state['n']}] LEFT BSE pc={a:#010x} lr={uc.reg_read(UC_ARM_REG_LR):#010x} sp={uc.reg_read(UC_ARM_REG_SP):#010x}")
        if a in (0xf03d1fe4,0xf03d1f9c) and not state.get('assert_logged'):
            state['assert_logged']=True
            print(f"[{state['n']}] ASSERT-LOG pc={a:#010x} r0={uc.reg_read(UC_ARM_REG_R0):#x} r1={uc.reg_read(UC_ARM_REG_R1):#010x} r2={uc.reg_read(UC_ARM_REG_R2):#010x} r3={uc.reg_read(UC_ARM_REG_R3):#010x} lr={uc.reg_read(UC_ARM_REG_LR):#010x} sp={uc.reg_read(UC_ARM_REG_SP):#010x}")
            print("  r1 str:",read_cstr(uc.reg_read(UC_ARM_REG_R1)))
        if a in (0xf04cf080,0xf04cf0a0,0xf04cf0b8,0xf04cef32):
            print(f"[{state['n']}] OS-ASSERT handler={a:#010x} lr={uc.reg_read(UC_ARM_REG_LR):#010x} r0={uc.reg_read(UC_ARM_REG_R0):#x} r1={uc.reg_read(UC_ARM_REG_R1):#x} r2={uc.reg_read(UC_ARM_REG_R2):#x} sp={uc.reg_read(UC_ARM_REG_SP):#010x}")
            state.setdefault('os_asserts',[]).append((state['n'],a,uc.reg_read(UC_ARM_REG_LR)))
        if a==0xf019968c:
            r0=uc.reg_read(UC_ARM_REG_R0)
            def xlate(va):
                l1=struct.unpack("<I",uc.mem_read(0x18000000+((va>>20)*4),4))[0]
                if l1&3==2: return (l1&~0xfffff)|(va&0xfffff)
                if l1&3==1:
                    e=struct.unpack("<I",uc.mem_read((l1&~0x3ff)+(((va>>12)&0xff)*4),4))[0]
                    return (e&~0xfff)|(va&0xfff) if e&3 else None
                if l1&3==3:
                    e=struct.unpack("<I",uc.mem_read((l1&~0xfff)+(((va>>10)&0x3ff)*4),4))[0]
                    return (e&~0x3ff)|(va&0x3ff) if e&3 else None
            pa=xlate(r0)
            try: print(f"[{state['n']}] DESC ptr={r0:#010x} pa={pa:#010x} words={[hex(x) for x in struct.unpack('<12I',uc.mem_read(pa,48))]}")
            except Exception as e: print('DESC err',e)
        if a==0xf01990aa and state['n']>49000000:
            sp=uc.reg_read(UC_ARM_REG_SP)
            ln=int.from_bytes(uc.mem_read(sp,4),'little') if False else None
            print(f"[{state['n']}] NORPROG dest={uc.reg_read(UC_ARM_REG_R0):#010x} src={uc.reg_read(UC_ARM_REG_R1):#010x} lr={uc.reg_read(UC_ARM_REG_LR):#010x} sp={sp:#010x}")
        if a==0xf0199250:
            print(f"[{state['n']}] NORERASE buf={uc.reg_read(UC_ARM_REG_R0):#010x} len={uc.reg_read(UC_ARM_REG_R1):#x} lr={uc.reg_read(UC_ARM_REG_LR):#010x}")
        if a in (0xf03d2bba,0xf03d2b66) and state['n']>8000000:
            print(f"[{state['n']}] CBUS {'R' if a==0xf03d2bba else 'W'} dev={uc.reg_read(UC_ARM_REG_R0)} reg={uc.reg_read(UC_ARM_REG_R1):#x} arg2={uc.reg_read(UC_ARM_REG_R2):#x} lr={uc.reg_read(UC_ARM_REG_LR):#010x}")
        if a==0xf02a95c6:
            print(f"[{state['n']}] IRQREG irq={uc.reg_read(UC_ARM_REG_R0)} handler={uc.reg_read(UC_ARM_REG_R1):#010x} lr={uc.reg_read(UC_ARM_REG_LR):#010x}")
        if a in (0xf029a260,0xf015f790,0xf029a208):
            print(f"[{state['n']}] HALTCHK pc={a:#010x} r0={uc.reg_read(UC_ARM_REG_R0):#x} lr={uc.reg_read(UC_ARM_REG_LR):#010x} sp={uc.reg_read(UC_ARM_REG_SP):#010x}")
        if a in (0xf01993b4,0xf019962c):
            print(f"[{state['n']}] NORFN pc={a:#010x} r0={uc.reg_read(UC_ARM_REG_R0):#010x} r1={uc.reg_read(UC_ARM_REG_R1):#010x} r2={uc.reg_read(UC_ARM_REG_R2):#010x} r3={uc.reg_read(UC_ARM_REG_R3):#010x} lr={uc.reg_read(UC_ARM_REG_LR):#010x}")
        if a==0xf03d2092:
            r1=uc.reg_read(UC_ARM_REG_R1); fmt=read_cstr(r1)
            if 'hw_reset' in fmt: print('  recent PCs:',[hex(x) for x in list(state['last'])[-120:]])
            print(f"[{state['n']}] OS-LOG ch={uc.reg_read(UC_ARM_REG_R0):#x} fmt={fmt!r} r2={uc.reg_read(UC_ARM_REG_R2):#010x} r3={uc.reg_read(UC_ARM_REG_R3):#010x} lr={uc.reg_read(UC_ARM_REG_LR):#010x}")
        if a in (BASE+0x31fe,BASE+0x3210,BASE+0x323c,BASE+0x32aa,BASE+0x2a46,BASE+0x2a7a) and state['n']>300000:
            print(f"[{state['n']}] CALL {a:#010x} r0={uc.reg_read(UC_ARM_REG_R0):#010x} r1={uc.reg_read(UC_ARM_REG_R1):#010x} r2={uc.reg_read(UC_ARM_REG_R2):#010x} lr={uc.reg_read(UC_ARM_REG_LR):#010x}")
        if a==BASE+0x331a:
            state['stop']='hw_reset_halt'; uc.emu_stop()
    cbus_regs={(1,0x16):0x100,(1,0):0x600,(2,0):0x600,(1,3):0x600,(2,3):0x600}  # RETU charger-present bit set = no charger path
    cbus_data=[0]
    import os as _dsp_os
    DSP_TRACE=bool(_dsp_os.environ.get('DSP_TRACE'))
    def hook_mem(uc,access,address,size,value,data):
        if (0x40000000<=address<0x40000100
                or address in (0x20100800,0x20101000)):
            import os as _intc_os
            if _intc_os.environ.get('INTC_TRACE') or _intc_os.environ.get('INTC_MASK'):
                _ic2=state['intc']; _pc=uc.reg_read(UC_ARM_REG_PC)
                if _intc_os.environ.get('INTC_TRACE'):
                    _k=(access,address,size,_pc)
                    _e=_ic2['agg'].setdefault(_k,{'n':0,'first':state['n'],
                        'last':state['n'],'vals':collections.Counter()})
                    _e['n']+=1; _e['last']=state['n']
                    if access==UC_MEM_WRITE and (len(_e['vals'])<12
                            or value in _e['vals']):
                        _e['vals'][value]+=1
                # Mask state is readable at +0x10 (VA ffc00090):
                # IRQ entry f0da01a0 reads it and bails if nonzero.
                # +8 write1 = mask strobe, +0xc write1 = unmask
                # strobe (critical-exit), +0x10 write0 = unmask
                # (scheduler-exit f02d5afe / IRQ trampoline
                # f0da02c0/f0da0304; counts in 100M trace: mask
                # 36623 = critical 31619 + scheduler 4944 +
                # irqreg 10 + IRQ-entry 50, unmask +0xc 31629,
                # +0x10=0 4981). Keep PA 0x40000090 memory synced
                # so the guest state read is truthful.
                _new_masked=None
                if access==UC_MEM_WRITE and address==0x40000088 and value&1:
                    _new_masked=True
                elif access==UC_MEM_WRITE and address==0x4000008c and value&1:
                    _new_masked=False
                elif access==UC_MEM_WRITE and address==0x40000090:
                    _new_masked=bool(value)
                if _new_masked is not None:
                    if _new_masked:
                        if _ic2['masked']: _ic2['mask_nested']+=1
                        _ic2['mask_w']+=1; _ic2['last_mask']=(state['n'],_pc)
                        if _ic2['first_mask'] is None:
                            _ic2['first_mask']=(state['n'],_pc)
                    else:
                        if not _ic2['masked']: _ic2['unmask_unmasked']+=1
                        _ic2['unmask_w']+=1
                        _ic2['last_unmask']=(state['n'],_pc)
                        if _ic2['first_unmask'] is None:
                            _ic2['first_unmask']=(state['n'],_pc)
                    _ic2['masked']=_new_masked
                    if _intc_os.environ.get('INTC_MASK'):
                        try: uc.mem_write(0x40000090,
                                 struct.pack('<I',1 if _new_masked else 0))
                        except Exception: pass
        if DSP_TRACE and (0x20036000<=address<0x20037000 or 0x20040200<=address<0x20040220):
            pc=uc.reg_read(UC_ARM_REG_PC)
            agg=state.setdefault('dsp_agg',{})
            k=(access,address,size,pc)
            e=agg.setdefault(k,{'n':0,'first':state['n'],'last':state['n'],'vals':collections.Counter()})
            e['n']+=1; e['last']=state['n']
            if len(e['vals'])<16 or value in e['vals']: e['vals'][value]+=1
            ev=state.setdefault('dsp_events',[])
            if len(ev)<4000: ev.append((state['n'],access,address,size,value,pc))
        if access==UC_MEM_WRITE and address==0x20030720:
            cbus_data[0]=value
        if access==UC_MEM_WRITE and address==0x2003071c:
            cbus_regs[(value>>6,value&0x1f)]=cbus_data[0]
        if access==UC_MEM_WRITE and address==0x20030718:
            dev,reg=value>>6,(value&0x1f)
            uc.mem_write(0x20030720,struct.pack('<I',cbus_regs.get((dev,reg),0)&0xffffffff))
        if access==UC_MEM_READ and address==0x40000008:
            uc.mem_write(address,struct.pack('<I',state.get('irq_pending') or 0xffffffff))
        if access==UC_MEM_WRITE and address==0x20101000:
            state['irq_pending']=0
        if access==UC_MEM_READ and address==0x20032d80:
            uc.mem_write(address,struct.pack('<I',1))
        if access==UC_MEM_READ and address==0x20036704:
            uc.mem_write(address,struct.pack('<I',4))
        if DSP_TRACE and state['n']>59600000 and _dsp_os.environ.get('DSP_STATUS') and access==UC_MEM_READ and address in (0x20036630,0x20036634,0x20036638,0x20036610,0x20036614,0x20036608):
            # env experiment: preset mailbox status/channel/len/FIFO (hex envs)
            _v=int(_dsp_os.environ.get({0x20036630:'DSP_STATUS',0x20036634:'DSP_CH34',0x20036638:'DSP_CH38',0x20036610:'DSP_R10',0x20036614:'DSP_LEN',0x20036608:'DSP_FIFO'}.get(address,'DSP_STATUS'),'0'),16)
            uc.mem_write(address,struct.pack('<I',_v&0xffffffff))
        if _dsp_os.environ.get('I2C') and 0x20032200<=address<0x20032240:
            _ic=state['i2c']; _off=address-0x20032200
            if access==UC_MEM_READ:
                _v={0:0x32,4:_ic['mask'],8:_ic['status'],0x10:1,
                    0x18:_ic['len'],0x24:_ic['ctrl'],0x2c:_ic['slave']}.get(_off)
                if _off==0x1c:
                    _v=_ic['regs'].get((_ic['rx_ptr']+_ic['rx_idx'])&0xff,0); _ic['rx_idx']+=1
                if _v is not None: uc.mem_write(address,struct.pack('<I',_v&0xffffffff))
            else:
                if _off==4: _ic['mask']=value
                elif _off==8:  # W1C status clear
                    _ic['status']&=~value
                    if _dsp_os.environ.get('I2C_IMPORTED') and value&0x08:
                        _ic['status']&=~0x8000  # RX 1-byte FIFO flag follows 0x08
                    uc.mem_write(0x20032208,struct.pack('<I',_ic['status']))
                elif _off==0x18: _ic['len']=value
                elif _off==0x2c: _ic['slave']=value
                elif _off==0x1c:
                    _ic['tx'].append(value&0xff)
                    if len(_ic['tx'])>=2:
                        _ic['regs'][(_ic['tx'][0]+len(_ic['tx'])-2)&0xff]=value&0xff
                    if len(_ic['tx'])==1: _ic['rx_ptr']=value&0xff
                elif _off==0x24:
                    _imp=bool(_dsp_os.environ.get('I2C_IMPORTED'))
                    _prev=_ic['ctrl']
                    # default: enable+bit1 self-clear. I2C_IMPORTED:
                    # only STOP bit1 self-clears; start bit0 is HW-
                    # cleared on completion, enable stays readable.
                    _ic['ctrl']=(value&~2) if _imp else (value&~0x402)
                    # I2C_IMPORTED: start only on bit0 0->1 transition
                    # (complete/STOP handler ctrl writes must not
                    # retrigger a transfer).
                    if value&0x400 and not _ic['queue'] and not (
                            _imp and not (value&1 and not _prev&1)):
                        _ic['n']+=1; _txbytes=list(_ic['tx']); _ic['tx']=[]; _ic['rx_idx']=0
                        _tx=bool(value&0x200); _ln=max(1,_ic['len'])
                        # data-ready IRQ per byte, then completion bit2
                        # (f0481674 -> callback); I2C_DONE env overrides.
                        # I2C_IMPORTED: FIFO handlers f0481512/f0481588
                        # move 2 bytes/event (1 if RX status bit15), so
                        # per-byte events overshoot chan count and the
                        # TX-feed handler overwrites chan+0x20 direction
                        # bits, corrupting complete callback r0.
                        _done=int(_dsp_os.environ.get('I2C_DONE','4'),16)
                        if _imp and _tx:
                            _ic['queue']=[0x10]*((_ln+1)//2)+[_done]
                        elif _imp:
                            _ic['queue']=[0x08]*(_ln//2)+([0x8008] if _ln&1 else [])+[_done]
                        else:
                            _ic['queue']=[0x10 if _tx else 0x08]*_ln+[_done]
                        # I2C_SLAVE10_RX1_COMBINED=1 (harness experiment,
                        # default off): slave 0x10 RX len1 delivers data
                        # + completion as one 0x800c status event.
                        if (_dsp_os.environ.get('I2C_SLAVE10_RX1_COMBINED')
                                and _ic['slave']==0x10 and not _tx and _ln==1):
                            _ic['queue']=[0x800c]
                        _ic['due']=state['approx']+int(__import__('os').environ.get('I2C_IRQ_DELAY','20000'))
                        print(f"[{state['approx']}] I2C xfer#{_ic['n']} {'TX' if _tx else 'RX'} slave={_ic['slave']:#x} len={_ln} ctrl={value:#x}"
                              + (f" txbytes={bytes(_txbytes).hex()} rx_ptr={_ic['rx_ptr']:#x} queue={[hex(q) for q in _ic['queue']]}"
                                 if _dsp_os.environ.get('I2C_TRACE_BYTES') else ''))
        if access==UC_MEM_READ and address==0x20032210:
            uc.mem_write(address,struct.pack('<I',1))
        if access==UC_MEM_READ and address==0x20032200:
            uc.mem_write(address,struct.pack('<I',0x32))
        if access==UC_MEM_READ and address==0x20050014:
            uc.mem_write(address,struct.pack('<I',2))
        if access==UC_MEM_READ and address==0x20022208:
            uc.mem_write(address,struct.pack('<I',8))
        if access==UC_MEM_READ and 0x20040200<=address<0x20040220:
            uc.mem_write(address,struct.pack('<I',1))
        if access==UC_MEM_READ and address==0x20040490:
            if __import__('os').environ.get('FREECNT'):
                # Freecnt is 131.072 kHz, 4x the ch44 32.768 kHz tick:
                # sleep-list catch-up f04ef184 converts freecnt delta to
                # OS units (800 Hz) as delta/163.84, and sig_timer sleep
                # adjustment f04ed8ae does the same. At mult=1 catch-up
                # credited only 100 of each 400 units, so sleep-list
                # timers (WD sig114) expired 4x late. FREECNT_MULT=1
                # restores the old (wrong-rate) model.
                _mult=int(__import__('os').environ.get('FREECNT_MULT','4'))
                state['timer']=state['approx']*_mult//int(__import__('os').environ.get('TICK_INSNS','6250'))
            else:
                state['timer']=state.get('timer',0)+0x100
            uc.mem_write(address,struct.pack('<I',state['timer']&0xffffffff))
        if access==UC_MEM_WRITE and 0x20022200<=address<0x20022220:
            state.setdefault('lcd',[]).append((address&0xff,size,value))
        import os as _o
        if _o.environ.get('TIMER'):
            _tick=int(_o.environ.get('TICK_INSNS','6250'))
            _chans={0x20040128:44,0x200401a8:36,0x200401c8:36}  # +0x28 compare/countdown; ch36 +0x48 shadow
            if access==UC_MEM_WRITE and address in _chans:
                _v=value if value<0x80000000 else (1<<32)-value  # ch36 +0x48 may be signed delta
                _ch=state.setdefault('tmr_ch',{}).setdefault(_chans[address],{'irq':_chans[address]})
                _ch['period']=_v; _ch['start']=state['approx']
                _ctick=_tick if _chans[address]==44 else _tick/300.0  # ch36 tick ~9.6MHz vs ch44 ~32kHz (submit us*9.6)
                _ch['ctick']=_ctick
                _ch['deadline']=(state['approx']+_v*_ctick) if _v else 0  # 0 = disarm (init zeroing)
                state['tmr_writes']=state.get('tmr_writes',0)+1
                if state['tmr_writes']<=10 or state['tmr_writes']%100==0: print(f"[{state['approx']}] TIMER irq{_chans[address]} compare write #{state['tmr_writes']} addr={address:#x} val={value:#x} pc={uc.reg_read(UC_ARM_REG_PC):#010x}")
            if access==UC_MEM_READ and address in (0x20040128,0x200401a8):
                _ch=state.get('tmr_ch',{}).get(_chans[address],{})
                if _ch.get('period'):
                    _rem=max(0,int(_ch['period']-(state['approx']-_ch.get('start',0))/_ch.get('ctick',_tick)))
                    uc.mem_write(address,struct.pack('<I',_rem))
                    state['tmr_reads']=state.get('tmr_reads',0)+1
                    if state['tmr_reads']<=10: print(f"[{state['approx']}] TIMER irq{_chans[address]} counter read rem={_rem} pc={uc.reg_read(UC_ARM_REG_PC):#010x}")
            if access==UC_MEM_READ and address in (0x20040168,0x200401e8):
                uc.mem_write(address,struct.pack('<I',0))  # status ready (wait loops poll ==0)
        # MMIO windows (PA and VA forms)
        if (0x20000000<=address<0x20200000 or 0x40000000<=address<0x40100000 or
            0xffb00000<=address<0xffe10000 or 0x14000000<=address<0x14100000):
            key=(access,address&~3)
            if access==UC_MEM_WRITE: state['writes'][key]+=1
            else: state['reads'][key]+=1
            if not __import__('os').environ.get('QUIET') and (state['n']>59900000 or (0x20030700<=address<0x20030800 and state['n']>8000000) or (state['mmio'][key]<3 and verbose)):
                print(f"[{state['n']}] MMIO {'W' if access==UC_MEM_WRITE else 'R'} {address:#010x} size={size} val={value:#x} pc={uc.reg_read(UC_ARM_REG_PC):#010x}")
            state['mmio'][key]+=1
        return True
    def hook_unmapped(uc,access,address,size,value,data):
        state['unmapped'].append((state['n'],access,address,size,uc.reg_read(UC_ARM_REG_PC)))
        if verbose: print(f"[{state['n']}] UNMAPPED access={access} addr={address:#010x} size={size} pc={uc.reg_read(UC_ARM_REG_PC):#010x}")
        if mapr(address,0x100000):
            return True
        state['stop']='unmapped_overlap'; return False
    def hook_invalid(uc,data):
        pc=uc.reg_read(UC_ARM_REG_PC)
        state.setdefault('invalid',[]).append((state['n'],pc))
        if len(state['invalid'])<20 and verbose: print(f"[{state['n']}] INVALID insn pc={pc:#010x} skipped")
        # clear N/Z? cache test loop: bne back; need Z=1 to exit. Set CPSR Z bit.
        cpsr=uc.reg_read(UC_ARM_REG_CPSR); uc.reg_write(UC_ARM_REG_CPSR,cpsr|0x40000000)
        uc.reg_write(UC_ARM_REG_PC,pc+(2 if cpsr&0x20 else 4))
        return True
    uc.hook_add(UC_HOOK_INSN_INVALID,hook_invalid)
    def hook_intr(uc,intno,data):
        print(f"[{state['n']}] INTR {intno} pc={uc.reg_read(UC_ARM_REG_PC):#010x} lr={uc.reg_read(UC_ARM_REG_LR):#010x} sp={uc.reg_read(UC_ARM_REG_SP):#010x} cpsr={uc.reg_read(UC_ARM_REG_CPSR):#010x}")
        state['stop']=f'intr{intno}'; uc.emu_stop()
    uc.hook_add(UC_HOOK_INTR,hook_intr)
    import os
    if not os.environ.get('FAST'): uc.hook_add(UC_HOOK_BLOCK,hook_block)
    for a in [0xf03d2092,0xf04cef32,0xf02a95c6]:
        uc.hook_add(UC_HOOK_CODE,hook_code,begin=a,end=a+3)
    def hook_gate(uc,address,size,data):
        lr=uc.reg_read(UC_ARM_REG_LR)
        if state.get('gate_n',0)<30:
            print(f"[{state['n']}] GATE pc={address:#010x} r0={uc.reg_read(UC_ARM_REG_R0):#010x} r1={uc.reg_read(UC_ARM_REG_R1):#x} r2={uc.reg_read(UC_ARM_REG_R2):#010x} r3={uc.reg_read(UC_ARM_REG_R3):#010x} lr={lr:#010x}")
        state['gate_n']=state.get('gate_n',0)+1
        uc.reg_write(UC_ARM_REG_R0,int(__import__('os').environ.get('GATE_RET','1')))
        uc.reg_write(UC_ARM_REG_PC,lr)
    uc.hook_add(UC_HOOK_CODE,hook_gate,begin=0xffff0400,end=0xffff1000)
    def hook_adc(uc,address,size,data):
        # HLE RETU/TAHVO ADC channel read (f016670e): ch1=battery mV, ch4=BSI raw
        ch=uc.reg_read(UC_ARM_REG_R0)
        val={1:3800,4:0x400,5:500}.get(ch,0x400)
        uc.reg_write(UC_ARM_REG_R0,val)
        uc.reg_write(UC_ARM_REG_PC,uc.reg_read(UC_ARM_REG_LR))
    uc.hook_add(UC_HOOK_CODE,hook_adc,begin=0xf016670e,end=0xf0166711)
    def hook_asic(uc,address,size,data):
        # HLE ASIC-id struct getter (f03d1af2): cached struct never initialised
        # without bootloader; byte4 must be 0x0b/0x0d (RETU/TAHVO id table)
        r0=uc.reg_read(UC_ARM_REG_R0)
        def xlate(va):
            l1=int.from_bytes(uc.mem_read(0x18000000+((va>>20)*4),4),'little')
            if l1&3==2: return (l1&~0xfffff)|(va&0xfffff)
            if l1&3==1:
                e=int.from_bytes(uc.mem_read((l1&~0x3ff)+(((va>>12)&0xff)*4),4),'little')
                return (e&~0xfff)|(va&0xfff) if e&3 else va
            return va
        # ASIC_BYTES env (imported-other-Muse verify): hex override, e.g.
        # 0a0000000b050000 satisfies f02a5446 checks byte0 0x0a/0x0c,
        # byte4 0x0b/0x0d, byte5>=5 when byte4==0x0b. Default unchanged.
        _asic=__import__('os').environ.get('ASIC_BYTES')
        uc.mem_write(xlate(r0),bytes.fromhex(_asic) if _asic else bytes([1,0,0,0,0x0b,0,0,0]))
        uc.reg_write(UC_ARM_REG_PC,uc.reg_read(UC_ARM_REG_LR))
    uc.hook_add(UC_HOOK_CODE,hook_asic,begin=0xf03d1af2,end=0xf03d1af5)
    def hook_erase_done(uc,address,size,data):
        # NOR erase-complete flag byte+1 bit2 normally set by IRQ; HLE set it
        r4=uc.reg_read(UC_ARM_REG_R4)
        def xlate(va):
            l1=int.from_bytes(uc.mem_read(0x18000000+((va>>20)*4),4),'little')
            if l1&3==2: return (l1&~0xfffff)|(va&0xfffff)
            if l1&3==1:
                e=int.from_bytes(uc.mem_read((l1&~0x3ff)+(((va>>12)&0xff)*4),4),'little')
                return (e&~0xfff)|(va&0xfff)
            if l1&3==3:
                e=int.from_bytes(uc.mem_read((l1&~0xfff)+(((va>>10)&0x3ff)*4),4),'little')
                return (e&~0x3ff)|(va&0x3ff)
            return va
        try:
            pa=xlate(r4+1)
            b=uc.mem_read(pa,1)[0]; uc.mem_write(pa,bytes([b|4]))
            if not state.get('erase_hle_logged'):
                state['erase_hle_logged']=True; print(f"[{state['n']}] ERASE-DONE HLE r4={r4:#010x} pa={pa:#010x} byte={b:#x}")
        except Exception as e: print('erase hle err',e)
    uc.hook_add(UC_HOOK_CODE,hook_erase_done,begin=0xfe000fd6,end=0xfe000fd9)
    def xlate_va(va):
        # Proper ARM926 L1/L2 decode, DEFAULT since 2026-12-20
        # (was env XLATE_FIX; proven general fix, see report
        # Menu id1 section): coarse/fine large-page (64K) and
        # fine small-page (4K) entries were mistranslated as
        # 4K/1K, so NORPROG HLE read_va() of heap VA d9d0dcb8
        # (L2 19e0055d type1) read PA 19e00cb8 nz15/2056
        # instead of PA 19e0dcb8 nz1669/2056 and fa/id1 chunk
        # was programmed empty -> MenuServer INTR4. XLATE_FIX
        # env is now a no-op. Other local xlate copies in this
        # file (asic/erase/snap/final) still use old decode.
        l1=int.from_bytes(uc.mem_read(0x18000000+((va>>20)*4),4),'little')
        if l1&3==2:
            if l1&(1<<18): return (l1&0xff000000)|(va&0xffffff)
            return (l1&~0xfffff)|(va&0xfffff)
        if l1&3==1:
            e=int.from_bytes(uc.mem_read((l1&~0x3ff)+(((va>>12)&0xff)*4),4),'little')
            if e&3==1: return (e&~0xffff)|(va&0xffff)
            if e&3: return (e&~0xfff)|(va&0xfff)
            return va
        if l1&3==3:
            e=int.from_bytes(uc.mem_read((l1&~0xfff)+(((va>>10)&0x3ff)*4),4),'little')
            if e&3==1: return (e&~0xffff)|(va&0xffff)
            if e&3==2: return (e&~0xfff)|(va&0xfff)
            if e&3==3: return (e&~0x3ff)|(va&0x3ff)
            return va
        return va
    def read_va(va,n):
        out=b''
        while n>0:
            pa=xlate_va(va); chunk=min(n,0x400-(va&0x3ff))  # tiny-page safe
            out+=bytes(uc.mem_read(pa,chunk)); va+=chunk; n-=chunk
        return out
    def hook_norprog_hle(uc,address,size,data):
        # f01990aa(dest VA, src VA, len on stack at entry sp+0x18?) args pushed {r0,r1,r2...}: len is 3rd arg r2? caller f0187886 r2=2, sp points src buffer
        dest=uc.reg_read(UC_ARM_REG_R0); src=uc.reg_read(UC_ARM_REG_R1); ln=uc.reg_read(UC_ARM_REG_R2)
        if ln>0x100000: ln=0
        data_bytes=read_va(src,ln)
        if __import__('os').environ.get('NOR_WATCH') and 0xc1de0000<=dest<0xc1e00000:
            _l1=int.from_bytes(uc.mem_read(0x18000000+((src>>20)*4),4),'little')
            print(f"[{state['n']}] NORPROG_HLE dest={dest:#010x} src={src:#010x} len={ln:#x} src_pa={xlate_va(src):#010x} l1={_l1:#010x} data_nonzero={sum(1 for c in data_bytes if c)}/{ln} data={data_bytes[:32].hex()} lr={uc.reg_read(UC_ARM_REG_LR):#010x}")
            if ln>=0x800:
                _e=int.from_bytes(uc.mem_read((_l1&~0x3ff)+(((src>>12)&0xff)*4),4),'little') if _l1&3==1 else 0
                print(f"[{state['n']}] NORPROG_BIG l2e={_e:#010x} cand=" + ' '.join(f"{c:#x}:{sum(1 for x in uc.mem_read(c,ln) if x)}/{bytes(uc.mem_read(c,16)).hex()}" for c in (0x19d0dcb8,0x18d0dcb8,src-0xc0000000,src-0xc1000000)))
                _hits=[]
                for _tb in range(0x18000000,0x18200000,0x4000):
                    _le=int.from_bytes(uc.mem_read(_tb+((src>>20)*4),4),'little')
                    if _le&3==2 and 0x18000000<=(_le&~0xfffff)<0x1a000000:
                        _pa=(_le&~0xfffff)|(src&0xfffff); _d=bytes(uc.mem_read(_pa,16))
                        _hits.append(f"tb={_tb:#x} l1={_le:#x} pa={_pa:#x} nz={sum(1 for x in uc.mem_read(_pa,ln) if x)} {_d.hex()}")
                print(f"[{state['n']}] NORPROG_BIG section_l1_hits={_hits[:20]}")
                _ram=bytes(uc.mem_read(0x18000000,0x2000000)); _pat=bytes.fromhex('530004'); _occ=[]
                _i=_ram.find(_pat)
                while _i>=0 and len(_occ)<30:
                    _occ.append(hex(0x18000000+_i)); _i=_ram.find(_pat,_i+1)
                print(f"[{state['n']}] NORPROG_BIG pat530004={_occ}")
        # dest VA cxxxxxxx -> PA dest-0xc0000000
        pa=dest-0xc0000000 if dest>=0xc0000000 else xlate_va(dest)
        old=bytes(uc.mem_read(pa,ln)) if ln else b''
        uc.mem_write(pa,bytes(a&b for a,b in zip(old,data_bytes)))
        uc.reg_write(UC_ARM_REG_R0,0)
        uc.reg_write(UC_ARM_REG_PC,uc.reg_read(UC_ARM_REG_LR))
    uc.hook_add(UC_HOOK_CODE,hook_norprog_hle,begin=0xf01990aa,end=0xf01990ad)
    def hook_norerase_hle(uc,address,size,data):
        buf=uc.reg_read(UC_ARM_REG_R0); ln=uc.reg_read(UC_ARM_REG_R1)
        pa=buf-0xc0000000 if buf>=0xc0000000 else xlate_va(buf)
        if 0<ln<=0x400000: uc.mem_write(pa,b'\xff'*ln)
        print(f"[{state['n']}] NORERASE-HLE buf={buf:#010x} len={ln:#x}")
        uc.reg_write(UC_ARM_REG_R0,0)
        uc.reg_write(UC_ARM_REG_PC,uc.reg_read(UC_ARM_REG_LR))
    uc.hook_add(UC_HOOK_CODE,hook_norerase_hle,begin=0xf0199250,end=0xf0199253)
    def hook_iserased_hle(uc,address,size,data):
        ptr=uc.reg_read(UC_ARM_REG_R0); ln=uc.reg_read(UC_ARM_REG_R1)
        pa=ptr-0xc0000000 if ptr>=0xc0000000 else xlate_va(ptr)
        data_bytes=bytes(uc.mem_read(pa,ln)) if 0<ln<=0x400000 else b''
        uc.reg_write(UC_ARM_REG_R0,0 if data_bytes==b'\xff'*len(data_bytes) else 1)
        uc.reg_write(UC_ARM_REG_PC,uc.reg_read(UC_ARM_REG_LR))
    uc.hook_add(UC_HOOK_CODE,hook_iserased_hle,begin=0xf0199bf2,end=0xf0199bf5)
    import os as _os
    if _os.environ.get('SKIP_ASSERT'):
        def hook_assert_skip(uc,address,size,data):
            print(f"[{state['n']}] SKIP-ASSERT lr={uc.reg_read(UC_ARM_REG_LR):#010x}")
            uc.reg_write(UC_ARM_REG_PC,uc.reg_read(UC_ARM_REG_LR))
        uc.hook_add(UC_HOOK_CODE,hook_assert_skip,begin=0xf04cef32,end=0xf04cef35)
    if _os.environ.get('TRACE_IDLE'):
        def hook_idle(uc,address,size,data):
            c=state.setdefault('idle_cnt',{}); a=address&~1; c[a]=c.get(a,0)+1
            if c[a]<=3 or c[a]%10000==0:
                print(f"[{state['n']}] IDLEFN {a:#010x} #{c[a]} r0={uc.reg_read(UC_ARM_REG_R0):#x} lr={uc.reg_read(UC_ARM_REG_LR):#010x}")
        for _a in (0xf044b71c,0xf044b6fc,0xf029a3b6,0xf0456006,0xf0482a90,0xf0482b08,0xf0482b72,0xf044be9a,0xf029a298,0xf0482b9c):
            uc.hook_add(UC_HOOK_CODE,hook_idle,begin=_a,end=_a+1)
    uc.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,hook_mem,begin=0x20000000,end=0x20200000)
    uc.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,hook_mem,begin=0x40000000,end=0x40002000)
    if DSP_TRACE:
        def hook_dsp_region(uc,access,address,size,value,data):
            # DSP0 NOR PA 0x1380000-0x1510000, reserved SDRAM PA 0x19e00000-0x1a000000 (tags 7/0x10), IRAM 0x8000000
            pc=uc.reg_read(UC_ARM_REG_PC)
            agg=state.setdefault('dsp_region_agg',{})
            k=(access,address&~0xfff,pc)
            e=agg.setdefault(k,{'n':0,'first':state['n'],'last':state['n'],'bytes':0})
            e['n']+=1; e['last']=state['n']; e['bytes']+=size
            return True
        uc.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,hook_dsp_region,begin=0x1380000,end=0x1510000)
        uc.hook_add(UC_HOOK_MEM_WRITE,hook_dsp_region,begin=0x19e00000,end=0x1a000000)
    pass # 0x40000000 hook removed for speed
    nor_state={'mode':0,'log':0}
    def hook_nor(uc,access,address,size,value,data):
        # NOR VA 0xc1000000.. (PA 0x01000000..); CFI unlock/erase/program model
        if access!=UC_MEM_WRITE: return True
        off=address-0xc1000000
        if state['n']>12900000 and nor_state['log']<20:
            print(f"[{state['n']}] NOR W va={address:#010x} off={off:#x} size={size} val={value:#x} pc={uc.reg_read(UC_ARM_REG_PC):#010x}")
            nor_state['log']+=1
        pa=0x01000000+off
        if __import__('os').environ.get('NOR_WATCH') and state['n']>249000000 and 0xc1de0000<=address<0xc1e00000:
            _w=nor_state.setdefault('watchva',{})
            _k=(uc.reg_read(UC_ARM_REG_PC),nor_state['mode'],size)
            _e=_w.setdefault(_k,[0,address,address,0])
            _e[0]+=1; _e[1]=min(_e[1],address); _e[2]=max(_e[2],address)
            if value: _e[3]+=1
            if _e[0]<=3:
                print(f"[{state['n']}] NOR_WATCH_VA addr={address:#x} pa={pa:#x} size={size} val={value:#x} pc={uc.reg_read(UC_ARM_REG_PC):#010x} mode={nor_state['mode']}")
        if __import__('os').environ.get('NOR_WB_VA') and nor_state['mode']==7:
            # CFI write-buffer program via VA (2026-12-20): mirror
            # hook_norpa mode7. Without this, count/data/confirm
            # writes fell through to command-restore and the data
            # never reached PA (fa/id1 0x808 chunk read back zero;
            # small id3/id4 use single-word mode3 and worked).
            # Env-gated, default off/unchanged.
            v=value&0xff
            if nor_state.pop('wb_count_va',False):
                nor_state['wb_left_va']=value+1
                old=uc.mem_read(address,size)
                state.setdefault('nor_pending',[]).append((address,bytes(old)))
            elif nor_state.get('wb_left_va',0)>0:
                nor_state['wb_left_va']-=1
                old=int.from_bytes(uc.mem_read(pa,size),'little')
                uc.mem_write(pa,(old&value).to_bytes(size,'little'))
                oldva=uc.mem_read(address,size)
                state.setdefault('nor_pending',[]).append((address,bytes(oldva)))
            elif v==0x29 and size==2:
                nor_state['mode']=0
                old=uc.mem_read(address,size)
                state.setdefault('nor_pending',[]).append((address,bytes(old)))
            else:
                old=int.from_bytes(uc.mem_read(pa,size),'little')
                uc.mem_write(pa,(old&value).to_bytes(size,'little'))
                oldva=uc.mem_read(address,size)
                state.setdefault('nor_pending',[]).append((address,bytes(oldva)))
            return True
        if nor_state['mode']==3:  # program: AND bits, restore old then AND
            old=int.from_bytes(uc.mem_read(pa,size),'little')
            uc.mem_write(pa,(old&value).to_bytes(size,'little'))
            nor_state['mode']=0
            return True
        v=value&0xff
        if v==0xaa and (off&0xfff)==0xaaa: nor_state['mode']=1
        elif v==0x55 and (off&0xfff)==0x554 and nor_state['mode']==1: nor_state['mode']=2
        elif nor_state['mode']==2 and v==0xa0: nor_state['mode']=3
        elif nor_state['mode']==2 and v==0x80: nor_state['mode']=4
        elif nor_state['mode']==4 and v==0xaa: nor_state['mode']=5
        elif nor_state['mode']==5 and v==0x55: nor_state['mode']=6
        elif nor_state['mode']==6 and v==0x30:
            base=pa&~0x1ffff
            state.setdefault('nor_pending',[]).append((base,b'\xff'*0x20000))
            print(f"[{state['n']}] NOR ERASE pa={base:#x}")
            nor_state['mode']=0
        elif v==0xf0: nor_state['mode']=0
        elif v==0x25:
            nor_state['mode']=7
            if __import__('os').environ.get('NOR_WB_VA'):
                nor_state['wb_count_va']=True
        # command writes must not pollute flash array: restore old value
        if not (nor_state['mode']==0 and v==0x30):
            old=uc.mem_read(address,size)
            state.setdefault('nor_pending',[]).append((address,bytes(old)))
        return True
    uc.hook_add(UC_HOOK_MEM_WRITE,hook_nor,begin=0xc0000000,end=0xc4000000)
    def hook_norpa(uc,access,address,size,value,data):
        for pa,data_bytes in state.pop('nor_pending',[]):
            uc.mem_write(pa,data_bytes)
        if __import__('os').environ.get('NOR_WATCH') and state['n']>249000000 and 0x1de0000<=address<0x1e00000:
            _w=nor_state.setdefault('watch',{})
            _k=(uc.reg_read(UC_ARM_REG_PC),nor_state['mode'],size)
            _e=_w.setdefault(_k,[0,address,address])
            _e[0]+=1; _e[1]=min(_e[1],address); _e[2]=max(_e[2],address)
            if _e[0]<=3 or address>=0x1de3f5c and _e[0]%200==0:
                print(f"[{state['n']}] NOR_WATCH addr={address:#x} size={size} val={value:#x} pc={uc.reg_read(UC_ARM_REG_PC):#010x} mode={nor_state['mode']} wb_left={nor_state.get('wb_left')} x{_e[0]}")
        pc=uc.reg_read(UC_ARM_REG_PC)
        if state['n']>48000000 and nor_state.get('log2',0)<200:
            print(f"[{state['n']}] NORPA W addr={address:#x} size={size} val={value:#x} pc={pc:#010x} mode={nor_state['mode']}"); nor_state['log2']=nor_state.get('log2',0)+1
        if not (0xfe000000<=pc<0xfe010000): return True
        v=value&0xff
        if nor_state['mode']==7:  # first write = count-1, then data, then 0x29 confirm
            if nor_state.pop('wb_count',False):
                nor_state['wb_left']=value+1
                old=uc.mem_read(address,size)
                state.setdefault('nor_pending',[]).append((address,bytes(old)))
            elif nor_state.get('wb_left',0)>0:
                nor_state['wb_left']-=1
                old=int.from_bytes(uc.mem_read(address,size),'little')
                state.setdefault('nor_pending',[]).append((address,(old&value).to_bytes(size,'little')))
            elif v==0x29 and size==2:
                nor_state['mode']=0
                old=uc.mem_read(address,size)
                state.setdefault('nor_pending',[]).append((address,bytes(old)))
            else:
                old=int.from_bytes(uc.mem_read(address,size),'little')
                state.setdefault('nor_pending',[]).append((address,(old&value).to_bytes(size,'little')))
            return True
        if nor_state['mode']==3:
            old=int.from_bytes(uc.mem_read(address,size),'little')
            state.setdefault('nor_pending',[]).append((address,(old&value).to_bytes(size,'little')))
            nor_state['mode']=0; return True
        seq=[0xaa,0x55]
        if nor_state['mode']==0 and v==0xaa: nor_state['mode']=1
        elif nor_state['mode']==1 and v==0x55: nor_state['mode']=2
        elif nor_state['mode']==2 and v==0xa0: nor_state['mode']=3
        elif nor_state['mode']==2 and v==0x80: nor_state['mode']=4
        elif nor_state['mode']==4 and v==0xaa: nor_state['mode']=5
        elif nor_state['mode']==5 and v==0x55: nor_state['mode']=6
        elif nor_state['mode']==6 and v==0x30:
            base=address&~0x1ffff
            state.setdefault('nor_pending',[]).append((base,b'\xff'*0x20000))
            print(f"[{state['n']}] NOR ERASE pa={base:#x}")
            state.setdefault('nor_pending',[]).append((address,b'\xff'*size))
            nor_state['mode']=0
        elif v==0xf0: nor_state['mode']=0
        elif v==0x25: nor_state['mode']=7; nor_state['wb_count']=True
        if v!=0x30:
            old=uc.mem_read(address,size)
            state.setdefault('nor_pending',[]).append((address,bytes(old)))
        return True
    uc.hook_add(UC_HOOK_MEM_WRITE,hook_norpa,begin=0,end=0x4000000)
    def hook_norread(uc,access,address,size,value,data):
        pc=uc.reg_read(UC_ARM_REG_PC)
        if 0xfe000000<=pc<0xfe010000 and state['n']>27000000 and nor_state['log']<120:
            print(f"[{state['n']}] NOR R addr={address:#x} size={size} pc={pc:#010x} val={uc.mem_read(address,size).hex()} pend={len(state.get('nor_pending',[]))}")
            nor_state['log']+=1
        return True
    pass # norread hook removed
    uc.hook_add(UC_HOOK_MEM_UNMAPPED,hook_unmapped)
    # entry regs: r0..r3 configurable, r2=bootinfo default
    for i,v in enumerate(cfg.get('regs',[0,0,cfg['bootinfo'],0])):
        uc.reg_write([UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3][i],v)
    uc.reg_write(UC_ARM_REG_SP,0x08004000)
    uc.reg_write(UC_ARM_REG_LR,0)
    try:
        uc.emu_start(BASE+0x3d0,0,count=max_insns+10)
    except UcError as e:
        state['stop']=f"UcError {e} pc={uc.reg_read(UC_ARM_REG_PC):#010x}"
    if __import__('os').environ.get('NOR_WATCH'):
        for _k,_e in sorted(nor_state.get('watch',{}).items()):
            print(f"NOR_WATCH_AGG pc={_k[0]:#010x} mode={_k[1]} size={_k[2]} n={_e[0]} addr={_e[1]:#x}..{_e[2]:#x}")
        for _k,_e in sorted(nor_state.get('watchva',{}).items()):
            print(f"NOR_WATCH_VA_AGG pc={_k[0]:#010x} mode={_k[1]} size={_k[2]} n={_e[0]} nonzero={_e[3]} addr={_e[1]:#x}..{_e[2]:#x}")
    import os as _intc_os2
    if _intc_os2.environ.get('INTC_TRACE') or _intc_os2.environ.get('INTC_MASK'):
        _ic2=state['intc']
        print(f"INTC summary masked={_ic2['masked']} mask_w={_ic2['mask_w']} "
              f"unmask_w={_ic2['unmask_w']} mask_nested={_ic2['mask_nested']} "
              f"unmask_unmasked={_ic2['unmask_unmasked']} "
              f"first_mask={_ic2['first_mask']} first_unmask={_ic2['first_unmask']} "
              f"last_mask={_ic2['last_mask']} last_unmask={_ic2['last_unmask']} "
              f"tmr_defer={_ic2['tmr_defer']} tmr_defer_blocks={_ic2['tmr_defer_blocks']} "
              f"tmr_defer_max={_ic2['tmr_defer_max']} "
              f"i2c_defer_blocks={_ic2['i2c_defer_blocks']} "
              f"inject_masked={_ic2['inject_masked']} "
              f"inject_masked_first={_ic2['inject_masked_first']}")
        if _intc_os2.environ.get('INTC_TRACE'):
            print('INTC_AGG access(16=R,17=W) addr size pc count first last vals')
            for (_acc,_addr,_sz,_pc),_e in sorted(_ic2['agg'].items(),
                    key=lambda kv:kv[1]['first']):
                print(f" {_acc} {_addr:#010x} sz{_sz} pc={_pc:#010x} x{_e['n']} "
                      f"first={_e['first']} last={_e['last']} "
                      f"vals={[(hex(v),c) for v,c in _e['vals'].most_common(8)]}")
    state['pc']=uc.reg_read(UC_ARM_REG_PC)
    state['sp']=uc.reg_read(UC_ARM_REG_SP)
    state['cpsr']=uc.reg_read(UC_ARM_REG_CPSR)
    try: state['sctlr']=uc.reg_read(UC_ARM_REG_CP15_C1_C0_0)
    except Exception: state['sctlr']=None
    try: state['ttbr']=uc.reg_read(UC_ARM_REG_C2_C0_0)
    except Exception: state['ttbr']=None
    state['uc']=uc; state['mapped']=mapped
    if verbose:
        print(f"STOP {state['stop']} insns={state['n']} pc={state['pc']:#010x} sp={state['sp']:#010x} cpsr={state['cpsr']:#010x} sctlr={state['sctlr']} ttbr={state['ttbr']}")
        print("last PCs:",[hex(x) for x in list(state['last'])[-15:]])
        print("top sampled PCs:",[(hex(k),v) for k,v in state['pc_hist'].most_common(10)])
    return state

def default_cfg(**kw):
    cfg=dict(
        bootinfo=0x18020000, imgtab=0x18010800,
        images=[("MCUSW",BASE,len(MCUSW)),
                ("PASUBTOC",0x18001000,0xea40),("PAPUBKEYS",0x1800fb00,0x600),
                ("NOR_DATA_CF",0x18010100,0x4c0),("DSP0",0xc1380000,0x18b480)],
        tags=[(0x0d,[1]),(0x0a,"IMGTAB"),
              (5,[0x4000,0x08000000]),          # size, base IRAM
              (4,[0x02000000,0x18000000]),     # size, base SDRAM PA guess
              (7,[0x00100000,0x19e00000]),
              (0x10,[0x00100000,0x19f00000]),
              (0,[0x40000000,0x00000000,0xec,0x220c,0,0,0]),  # type0 NOR bank: size,base,mfr,device
              (8,[0x01152000,0x30100000,0,0,0,0]),  # type8 MCUSW: size, PA, extras
              (8,[0x03000000,0x01000000,0,0,0,0])],  # type8 NOR bank
    )
    cfg.update(kw); return cfg

if __name__=="__main__":
    n=int(sys.argv[1]) if len(sys.argv)>1 else 2000000
    st=run(default_cfg(),n)
    import json,collections as _c
    with open('/tmp/rm561-lcd.json','w') as f: json.dump(st.get('lcd',[]),f)
    _data=[v for a,sz,v in st.get('lcd',[]) if a==0x10]  # pixel/cmd port; +0x14 is engine setup constants
    print('lcd data writes',len(_data),'distinct',len(set(_data)),'top',_c.Counter(_data).most_common(10),'first20',[hex(x) for x in _data[:20]],'last20',[hex(x) for x in _data[-20:]])
    print('lcd writes',len(st.get('lcd',[])),'idle_cnt',{hex(k):v for k,v in st.get('idle_cnt',{}).items()},'tmr_w',st.get('tmr_writes',0),'tmr_fire',st.get('tmr_fires',0),'tmr_reads',st.get('tmr_reads',0),'freecnt',st.get('timer',0))
    _uc=st['uc']
    def _fx(va):
        l1=int.from_bytes(_uc.mem_read(0x18000000+((va>>20)*4),4),'little')
        if l1&3==2: return (l1&~0xfffff)|(va&0xfffff)
        if l1&3==1:
            e=int.from_bytes(_uc.mem_read((l1&~0x3ff)+(((va>>12)&0xff)*4),4),'little'); return (e&~0xfff)|(va&0xfff)
        if l1&3==3:
            e=int.from_bytes(_uc.mem_read((l1&~0xfff)+(((va>>10)&0x3ff)*4),4),'little'); return (e&~0x3ff)|(va&0x3ff)
        return va
    for _name,_va,_n in [('aba0',0xd80aaba0,16),('sleepflags',0xd80a8d44,4),('tmrstate',0xd80ab158,40),('nextwake_ptr',0xd80abebc,4)]:
        try: print('FINAL',_name,hex(_fx(_va)),_uc.mem_read(_fx(_va),_n).hex())
        except Exception as e: print('FINAL',_name,e)
    for name in ('writes','reads'):
        print(name,[(hex(a),c) for (acc,a),c in st[name].most_common(40)])
    if st.get('dsp_agg'):
        print('DSP_AGG access(16=R,17=W) addr size pc count first last vals')
        for (acc,addr,sz,pc),e in sorted(st['dsp_agg'].items(),key=lambda kv:kv[1]['first']):
            print(f" {acc} {addr:#010x} sz{sz} pc={pc:#010x} x{e['n']} first={e['first']} last={e['last']} vals={[(hex(v),c) for v,c in e['vals'].most_common(8)]}")
        print('DSP_EVENTS after 59M (n,acc,addr,size,val,pc)')
        for ev in st.get('dsp_events',[]):
            if ev[0]>59000000: print(f" {ev[0]} acc{ev[1]} {ev[2]:#010x} sz{ev[3]} val={ev[4]:#x} pc={ev[5]:#010x}")
    if st.get('dsp_region_agg'):
        print('DSP_REGION_AGG access page pc count bytes first last')
        for (acc,page,pc),e in sorted(st['dsp_region_agg'].items(),key=lambda kv:-kv[1]['n'])[:80]:
            print(f" {acc} page={page:#010x} pc={pc:#010x} x{e['n']} bytes={e['bytes']} first={e['first']} last={e['last']}")
