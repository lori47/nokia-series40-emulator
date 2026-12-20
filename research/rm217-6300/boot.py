import struct, sys, collections, re, os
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
        if addr<0x4000000: uc.mem_write(addr,bytes(data))  # RM-217 PAPUBKEYS addr=0xffffffff sentinel
    for path in [os.environ.get("RM217_PPM","rm217.ppm"),
                 os.environ.get("RM217_IMAGE","rm217.image")]:
        import os
        for name,addr,data in parse(os.path.expanduser(path)):
            uc.mem_write(addr,bytes(data))
    # MCUSW XIP at VA/PA f0100000
    mapr(0xc0000000,0x2000000); uc.mem_write(0xc0000000,bytes(uc.mem_read(0,0x2000000)))  # NOR VA window
    uc.mem_write(BASE,MCUSW)
    mapr(0x30000000,0x2000000); uc.mem_write(0x30100000,MCUSW)
    # Also place small images in RAM if cfg says (image table pointing there)
    for name,addr,size in cfg['images']:
        if name in ("PASUBTOC","PAPUBKEYS","NOLO","PRIMAPP","UPDAPP","NOR_DATA_CF"):
            if name=="NOR_DATA_CF":
                uc.mem_write(addr,bytes(uc.mem_read(0x592c0,size)))
            else:
                r=largest(name); uc.mem_write(addr,bytes(r[2][:size]))
    if os.environ.get('PMMCONF'):
        # Imported 6300 claim: BSE synthesizes tag 0x0f from PMM_CONF blob
        # at image+0x3d0 only when the image-table entry points at the real
        # subimage mapped in SDRAM (0x18040000, size 0x740), not NOR VA
        # 0xc1060000. Env-gated; default entry/mapping unchanged.
        uc.mem_write(0x18040000,bytes(largest("PMM_CONF")[2][:0x740]))
    tags,table=build_tags(cfg)
    uc.mem_write(cfg['bootinfo'],tags)
    uc.mem_write(cfg['imgtab'],table)
    if cfg.get('magic_top'):
        # write magic at tag5 end-0x1800 PA
        uc.mem_write(cfg['magic_top'],struct.pack("<I",0x067308ca))
    state={'n':0,'last':collections.deque(maxlen=600),'pc_hist':collections.Counter(),
           'mmio':collections.Counter(),'unmapped':[],'logs':[],'asserts':[],'stop':None,
           'reads':collections.Counter(),'writes':collections.Counter()}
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
        _tmr_due = None; _tmr_ch_due = None
        if _os.environ.get('TIMER'):
            for _addr,_ch in state.get('tmr_ch',{}).items():
                if _ch.get('deadline') and state['approx']>=_ch['deadline']:
                    _tmr_due=_ch['irq']; _tmr_ch_due=_ch
                    # TIMER_PENDING=1: keep deadline until IRQ actually
                    # injected (HW pends it while CPSR I-bit set); default
                    # old behaviour clears it here even if I-bit blocks.
                    if not _os.environ.get('TIMER_PENDING'): _ch['deadline']=0
                    break
        if (_os.environ.get('IRQ') and state['approx']>int(_os.environ.get('IRQ_START','60000000')) and state['approx']-state.get('last_irq',0)>int(_os.environ.get('IRQ_EVERY','200000'))) or _tmr_due:
            cpsr=uc.reg_read(UC_ARM_REG_CPSR)
            if not (cpsr&0x80):
                if _tmr_ch_due is not None: _tmr_ch_due['deadline']=0
                state['last_irq']=state['approx']
                _nums=[_tmr_due] if _tmr_due else [int(x) for x in _os.environ.get('IRQNUMS','44').split(',')]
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
        if DSP_TRACE and (0x20036000<=address<0x20037000 or 0x20040200<=address<0x20040220):
            pc=uc.reg_read(UC_ARM_REG_PC)
            agg=state.setdefault('dsp_agg',{})
            k=(access,address,size,pc)
            e=agg.setdefault(k,{'n':0,'first':state['n'],'last':state['n'],'vals':collections.Counter()})
            e['n']+=1; e['last']=state['n']
            if len(e['vals'])<16 or value in e['vals']: e['vals'][value]+=1
            ev=state.setdefault('dsp_events',[])
            if len(ev)<4000: ev.append((state['n'],access,address,size,value,pc))
        if access==UC_MEM_WRITE and address==0x201ef000 and __import__('os').environ.get('TRACEPORT'):
            import sys as _s; _s.stdout.write(bytes([value&0xff]).decode('latin1') if size==1 else value.to_bytes(size,'little').decode('latin1','replace')); _s.stdout.flush()
        if access==UC_MEM_WRITE and address==0x20030720:
            cbus_data[0]=value
        if access==UC_MEM_WRITE and address==0x2003071c:
            _dev,_reg=value>>6,(value&0x1f); _val=cbus_data[0]
            # CBUS ADC model (imported 6300 claim, env-gated): dev1 reg8
            # bits13:10 = ADC select (battery ch1 -> select 8, write
            # 0x2000), low 10 bits = raw result read back via field
            # 0x000803ff. Verbatim storage left raw=0 -> 2581 mV -> mode 2.
            # CBUS_ADC_SEL<n>=<hex> per-select raw, else CBUS_ADC_RAW=<hex>.
            if _dev==1 and _reg==8:
                _sel=(_val>>10)&0xf
                _raw=os.environ.get(f'CBUS_ADC_SEL{_sel}',os.environ.get('CBUS_ADC_RAW'))
                if _raw is None and any(k.startswith('CBUS_ADC_') for k in os.environ):
                    _raw='0'  # other selects raw 0; don't leak prior result
                if _raw is not None:
                    _val=(_val&~0x3ff)|(int(_raw,16)&0x3ff)
                    if state.get('adc_log',0)<20:
                        state['adc_log']=state.get('adc_log',0)+1
                        print(f"[{state['n']}] CBUS-ADC dev1 reg8 select={_sel} raw={int(_raw,16)&0x3ff:#x} stored={_val:#x}")
            cbus_regs[(_dev,_reg)]=_val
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
        print(f"[{state['n']}] INTR {intno} pc={uc.reg_read(UC_ARM_REG_PC):#010x} lr={uc.reg_read(UC_ARM_REG_LR):#010x} sp={uc.reg_read(UC_ARM_REG_SP):#010x} cpsr={uc.reg_read(UC_ARM_REG_CPSR):#010x} regs={[hex(uc.reg_read(r)) for r in (UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7)]}")
        state['stop']=f'intr{intno}'; uc.emu_stop()
    uc.hook_add(UC_HOOK_INTR,hook_intr)
    import os
    if not os.environ.get('FAST'): uc.hook_add(UC_HOOK_BLOCK,hook_block)
    def hook_halt217(uc,address,size,data):
        print(f"[{state['n']}] HALT217 fn={address:#010x} lr={uc.reg_read(UC_ARM_REG_LR):#010x} sp={uc.reg_read(UC_ARM_REG_SP):#010x} r0={uc.reg_read(UC_ARM_REG_R0):#x} r1={uc.reg_read(UC_ARM_REG_R1):#x}")
        def _xl(va):
            l1=int.from_bytes(uc.mem_read(0x18000000+((va>>20)*4),4),'little')
            if l1&3==2: return (l1&~0xfffff)|(va&0xfffff)
            if l1&3==1:
                e=int.from_bytes(uc.mem_read((l1&~0x3ff)+(((va>>12)&0xff)*4),4),'little'); return (e&~0xfff)|(va&0xfff)
            if l1&3==3:
                e=int.from_bytes(uc.mem_read((l1&~0xfff)+(((va>>10)&0x3ff)*4),4),'little'); return (e&~0x3ff)|(va&0x3ff)
            return va
        try: print(' stack:',[hex(x) for x in struct.unpack('<16I',uc.mem_read(_xl(uc.reg_read(UC_ARM_REG_SP)),64))])
        except Exception as e: print(e)
        if address==0xf08a25b2: state['stop']='hw_reset_halt217'; uc.emu_stop()
    def hook_gettag217(uc,address,size,data):
        if os.environ.get('PMMCONF'):
            # Real supply path: BSE itself synthesizes tag 0x0f from
            # PMM_CONF; fabricated-struct HLE must not run.
            if os.environ.get('TRACE217') and state.get('gettag_log',0)<30:
                state['gettag_log']=state.get('gettag_log',0)+1
                print(f"[{state['n']}] GETTAG type={uc.reg_read(UC_ARM_REG_R0):#x} idx={uc.reg_read(UC_ARM_REG_R1)} lr={uc.reg_read(UC_ARM_REG_LR):#010x} (real, no HLE)")
            return
        if uc.reg_read(UC_ARM_REG_R0)==0x0f:
            ptr=0xd85e4000
            def _xl2(va):
                l1=int.from_bytes(uc.mem_read(0x18000000+((va>>20)*4),4),'little')
                if l1&3==2: return (l1&~0xfffff)|(va&0xfffff)
                if l1&3==1:
                    e=int.from_bytes(uc.mem_read((l1&~0x3ff)+(((va>>12)&0xff)*4),4),'little'); return (e&~0xfff)|(va&0xfff)
                if l1&3==3:
                    e=int.from_bytes(uc.mem_read((l1&~0xfff)+(((va>>10)&0x3ff)*4),4),'little'); return (e&~0x3ff)|(va&0x3ff)
                return va
            _gid=int.from_bytes(uc.mem_read(_xl2(0xd801b0d0),4),'little')
            print(f" GETTAG-F global d801b0d0={_gid:#x}")
            uc.mem_write(_xl2(ptr+0x100),struct.pack('<HHI',0xffff,0,0)+bytes(24))
            uc.mem_write(_xl2(ptr),struct.pack('<12I',0x0f,0x30,0,0xc1060400,0,0,0,0,0,0,0,0))
            print(f"[{state['n']}] GETTAG-F HLE lr={uc.reg_read(UC_ARM_REG_LR):#010x}")
            uc.reg_write(UC_ARM_REG_R0,ptr); uc.reg_write(UC_ARM_REG_PC,uc.reg_read(UC_ARM_REG_LR))
    uc.hook_add(UC_HOOK_CODE,hook_gettag217,begin=0xf079c54c,end=0xf079c54f)
    if os.environ.get('TRACE217'):
        def hook_trace217(uc,address,size,data):
            a=address&~1; c=state.setdefault('trace217_cnt',{}); c[a]=c.get(a,0)+1
            if a==0xf04ba26a: print(f"[{state['n']}] TRACE217 config-init entry (get_tag 0xf caller)")
            elif a==0xf04ba274: print(f"[{state['n']}] TRACE217 get_tag(0xf) returned r0={uc.reg_read(UC_ARM_REG_R0):#010x}")
            elif a==0xf04ba306: print(f"[{state['n']}] TRACE217 config-init complete (0xf04ba306)")
            elif a==0xf0a67564: print(f"[{state['n']}] TRACE217 mode-getter entry lr={uc.reg_read(UC_ARM_REG_LR):#010x}")
            elif a==0xf0a675ae: print(f"[{state['n']}] TRACE217 mode decision battery_r4={uc.reg_read(UC_ARM_REG_R4)} mode_r5={uc.reg_read(UC_ARM_REG_R5)}")
            elif a==0xf0a6ad94 and c[a]<=10: print(f"[{state['n']}] TRACE217 ADC calibrate raw_r0={uc.reg_read(UC_ARM_REG_R0):#x} ch_r1={uc.reg_read(UC_ARM_REG_R1)}")
            elif a==0xf0980e10: print(f"[{state['n']}] TRACE217 I2C ID-check entry (0xf0980e10) lr={uc.reg_read(UC_ARM_REG_LR):#010x}")
            elif a==0xf0980f94 and c[a]<=5: print(f"[{state['n']}] TRACE217 field-read 0xf0980f94 r0={uc.reg_read(UC_ARM_REG_R0):#x} lr={uc.reg_read(UC_ARM_REG_LR):#010x}")
            elif a==0xf098100e and c[a]==1: print(f"[{state['n']}] TRACE217 I2C completion-wait spin entered (0xf098100e)")
        for _a in (0xf04ba26a,0xf04ba274,0xf04ba306,0xf0a67564,0xf0a675ae,0xf0a6ad94,0xf0980e10,0xf0980f94,0xf098100e):
            uc.hook_add(UC_HOOK_CODE,hook_trace217,begin=_a,end=_a+1)
    for _a in (0xf08a2548,0xf08a25b2):
        uc.hook_add(UC_HOOK_CODE,hook_halt217,begin=_a,end=_a+1)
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
        uc.mem_write(xlate(r0),bytes([1,0,0,0,0x0b,0,0,0]))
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
        l1=int.from_bytes(uc.mem_read(0x18000000+((va>>20)*4),4),'little')
        if l1&3==2: return (l1&~0xfffff)|(va&0xfffff)
        if l1&3==1:
            e=int.from_bytes(uc.mem_read((l1&~0x3ff)+(((va>>12)&0xff)*4),4),'little'); return (e&~0xfff)|(va&0xfff)
        if l1&3==3:
            e=int.from_bytes(uc.mem_read((l1&~0xfff)+(((va>>10)&0x3ff)*4),4),'little'); return (e&~0x3ff)|(va&0x3ff)
        return va
    def read_va(va,n):
        out=b''
        while n>0:
            pa=xlate_va(va); chunk=min(n,0x1000-(va&0xfff))
            out+=bytes(uc.mem_read(pa,chunk)); va+=chunk; n-=chunk
        return out
    def hook_norprog_hle(uc,address,size,data):
        # f01990aa(dest VA, src VA, len on stack at entry sp+0x18?) args pushed {r0,r1,r2...}: len is 3rd arg r2? caller f0187886 r2=2, sp points src buffer
        dest=uc.reg_read(UC_ARM_REG_R0); src=uc.reg_read(UC_ARM_REG_R1); ln=uc.reg_read(UC_ARM_REG_R2)
        if ln>0x100000: ln=0
        data_bytes=read_va(src,ln)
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
        elif v==0x25: nor_state['mode']=7
        # command writes must not pollute flash array: restore old value
        if not (nor_state['mode']==0 and v==0x30):
            old=uc.mem_read(address,size)
            state.setdefault('nor_pending',[]).append((address,bytes(old)))
        return True
    uc.hook_add(UC_HOOK_MEM_WRITE,hook_nor,begin=0xc0000000,end=0xc4000000)
    def hook_norpa(uc,access,address,size,value,data):
        for pa,data_bytes in state.pop('nor_pending',[]):
            uc.mem_write(pa,data_bytes)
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
    state['pc']=uc.reg_read(UC_ARM_REG_PC)
    state['sp']=uc.reg_read(UC_ARM_REG_SP)
    state['cpsr']=uc.reg_read(UC_ARM_REG_CPSR)
    try: state['sctlr']=uc.reg_read(UC_ARM_REG_CP15_C1_C0_0)
    except Exception: state['sctlr']=None
    try: state['ttbr']=uc.reg_read(UC_ARM_REG_CP15_C2_C0_0)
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
                ("PASUBTOC",0x18001000,0xe3c0),("PAPUBKEYS",0x1800fb00,0x600),
                ("NOR_DATA_CF",0x18010100,0x4c0),("DSP0",0xc0200000,0x110000),
                # PMMCONF=1: correct entry 0x18040000/0x740 (real subimage
                # mapped there in run()); default NOR VA 0xc1060000 kept.
                ("PMM_CONF",0x18040000 if os.environ.get('PMMCONF') else 0xc1060000,0x740),
                ("SBIF_CONF",0xc1068000,0x480)],
        tags=[(0x0d,[1]),(0x0a,"IMGTAB"),
              (5,[0x4000,0x08000000]),          # size, base IRAM
              (4,[0x02000000,0x18000000]),     # size, base SDRAM PA guess
              (7,[0x00100000,0x19e00000]),
              (0x10,[0x00100000,0x19f00000]),
              # type0: size,base,ASIC_HI,ASIC_LO (ASIC switch compares
              # (tag0[+0x10]<<16)|tag0[+0x14]; RM-217 wants 0xec2204,
              # RM-561 default 0xec220c). Env-gated, defaults unchanged.
              (0,[0x40000000,0x00000000,
                  int(os.environ.get('ASIC_HI','ec'),16),
                  int(os.environ.get('ASIC_LO','220c'),16),0,0,0]),
              (8,[0x00d05000,0x30100000,0,0,0,0]),  # type8 MCUSW: size, PA, extras
              (8,[0x03000000,0x01000000,0,0,0,0])],  # type8 NOR bank
    )
    cfg.update(kw); return cfg

if __name__=="__main__":
    n=int(sys.argv[1]) if len(sys.argv)>1 else 2000000
    st=run(default_cfg(),n)
    import json,collections as _c
    with open('/tmp/rm217-lcd.json','w') as f: json.dump(st.get('lcd',[]),f)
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
