"""Trace MTC object register/deregister/lookup (f0449f4a/f0449eb6/f0449e56,
dispatcher f0449ffc, register wrapper f044b218) for RM-561 boot.
List global VA 0xd80aaae8: +8 head, +0xc current, +0x10 tail.
Node: +0 prev, +4 next, +8 halfword id, +0xa byte type/prio.
Run: TIMER=1 FREECNT=1 TICK_INSNS=250 QUIET=1 ../.venv/bin/python -u msg_trace.py [insns]
"""
import struct, sys, collections
import boot
from unicorn import *
from unicorn.arm_const import *

approx=[0]; events=[]; counts=collections.Counter(); last_uc=[None]
LIST_VA=0xd80aaae8
def xlate(uc,va):
    l1=int.from_bytes(uc.mem_read(0x18000000+((va>>20)*4),4),'little')
    if l1&3==2: return (l1&~0xfffff)|(va&0xfffff)
    if l1&3==1:
        e=int.from_bytes(uc.mem_read((l1&~0x3ff)+(((va>>12)&0xff)*4),4),'little')
        return (e&~0xfff)|(va&0xfff) if e&3 else None
    if l1&3==3:
        e=int.from_bytes(uc.mem_read((l1&~0xfff)+(((va>>10)&0x3ff)*4),4),'little')
        return (e&~0x3ff)|(va&0x3ff) if e&3 else None
    return None
def rd(uc,va,n):
    pa=xlate(uc,va)
    return bytes(uc.mem_read(pa,n)) if pa is not None else b''
def u32(uc,va):
    b=rd(uc,va,4); return struct.unpack("<I",b)[0] if len(b)==4 else None
def walk(uc):
    out=[]; node=u32(uc,LIST_VA+8); seen=set()
    while node and node not in seen and len(out)<64:
        seen.add(node); b=rd(uc,node,16)
        if len(b)<16: break
        prev,nxt=struct.unpack_from("<II",b,0)
        out.append((node,struct.unpack_from("<H",b,8)[0],b[10],b[11],prev,nxt))
        node=nxt
    return out

def install(uc):
    last_uc[0]=uc
    uc.hook_add(UC_HOOK_BLOCK, lambda u,a,s,d: approx.__setitem__(0,approx[0]+s//2))
    def mk(name):
        def h(u,address,size,data):
            r=[u.reg_read(x) for x in (UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_SP,UC_ARM_REG_LR)]
            counts[(name,r[5])]+=1
            ev=(approx[0],name,r)
            if len(events)<4000: events.append(ev)
            if name in ('dereg','disp','regwrap') or approx[0]>60000000:
                extra=''
                if name=='reg':  # r1=node ptr
                    b=rd(u,r[1],16); extra=f" node16={b.hex()}"
                if name=='dereg':
                    extra=f" list={[(hex(n),hex(i),t) for n,i,t,_,_,_ in walk(u)]} hdr={rd(u,LIST_VA,32).hex()}"
                print(f"MSG {approx[0]} {name} r0={r[0]:#x} r1={r[1]:#x} r2={r[2]:#x} r3={r[3]:#x} sp={r[4]:#010x} lr={r[5]:#010x}{extra}",flush=True)
        return h
    for name,addr in [('lookup',0xf0449e56),('dereg',0xf0449eb6),('reg',0xf0449f4a),
                      ('disp',0xf0449ffc),('regwrap',0xf044b218),
                      ('state433a',0xf01c433a),('stop4048',0xf01c4048),('reg43c6',0xf01c43c6)]:
        uc.hook_add(UC_HOOK_CODE, mk(name), begin=addr, end=addr+1)
    import os
    if os.environ.get('DSP_HS'):
        hs={'start':None,'stage':0,'pending':0}
        def inject(u,num):
            cpsr=u.reg_read(UC_ARM_REG_CPSR)
            if cpsr&0x80: return False
            hs['pending']=num
            pc=u.reg_read(UC_ARM_REG_PC)
            u.reg_write(UC_ARM_REG_CPSR,(cpsr&~0x3f)|0x12|0x80)
            try: u.reg_write(UC_ARM_REG_SPSR,cpsr)
            except Exception: pass
            u.reg_write(UC_ARM_REG_LR,pc+4); u.reg_write(UC_ARM_REG_PC,0xffff0018)
            print(f"DSPHS {approx[0]} inject IRQ{num} from pc={pc:#010x}",flush=True)
            return True
        def hs_block(u,address,size,data):
            if hs['start'] is None: return
            # keep D2M header magic once stage2 done
            if hs['stage']>=2:
                try: u.mem_write(0x08003c00,struct.pack('<I',0x55555555))
                except Exception: pass
            if hs['stage']==0 and approx[0]>hs['start']+1000000:
                if inject(u,23): hs['stage']=1; hs['t1']=approx[0]
            elif hs['stage']==1 and approx[0]>hs.get('t1',0)+2000000:
                if inject(u,23): hs['stage']=2
        uc.hook_add(UC_HOOK_BLOCK, hs_block)
        def hs_read(u,access,address,size,value,data):
            if address==0x40000008 and hs['pending']:
                u.mem_write(address,struct.pack('<I',hs['pending']))
            return True
        uc.hook_add(UC_HOOK_MEM_READ, hs_read, begin=0x40000008, end=0x4000000b)
        def hs_write(u,access,address,size,value,data):
            if address in (0x20040284,0x20040288):
                print(f"DSPHS {approx[0]} {'doorbell' if address==0x20040284 else 'ack'} val={value:#x} pc={u.reg_read(UC_ARM_REG_PC):#010x}",flush=True)
            if address in (0x20101000,0x20100800):
                hs['pending']=0
            return True
        uc.hook_add(UC_HOOK_MEM_WRITE, hs_write, begin=0x20040280, end=0x2004028f)
        uc.hook_add(UC_HOOK_MEM_WRITE, hs_write, begin=0x20100800, end=0x2010100f)
        for name,addr in [('mdi_init',0xf0453c24),('dsp_start',0xf0454400),('hs_stage1',0xf0453bf8),('hs_stage2',0xf0453b74),('irq19_drain',0xf0453aa5)]:
            def mkhs(name=name):
                def h(u,address,size,data):
                    print(f"DSPHS {approx[0]} {name} lr={u.reg_read(UC_ARM_REG_LR):#010x}",flush=True)
                    if name=='dsp_start' and hs['start'] is None: hs['start']=approx[0]
                return h
            uc.hook_add(UC_HOOK_CODE, mkhs(), begin=addr, end=addr+1)
    if os.environ.get('SKIP_DEREG'):
        def skip(u,address,size,data):
            print(f"MSG {approx[0]} SKIP_DEREG r0={u.reg_read(UC_ARM_REG_R0):#x} r1={u.reg_read(UC_ARM_REG_R1):#x}",flush=True)
            u.reg_write(UC_ARM_REG_R0,0)
            u.reg_write(UC_ARM_REG_PC,u.reg_read(UC_ARM_REG_LR))
        uc.hook_add(UC_HOOK_CODE, skip, begin=0xf0449eb6, end=0xf0449eb7)

_RealUc=Uc
def _make(arch,mode):
    uc=_RealUc(arch,mode); orig=uc.emu_start
    def start(begin,until,timeout=0,count=0):
        install(uc); return orig(begin,until,timeout=timeout,count=count)
    uc.emu_start=start; return uc
boot.Uc=_make

if __name__=='__main__':
    n=int(sys.argv[1]) if len(sys.argv)>1 else 80000000
    st=boot.run(boot.default_cfg(),n,verbose=False)
    uc=st['uc']
    print(f"MSGTRACE stop={st['stop']} approx={approx[0]} pc={st['pc']:#010x}")
    print("counts",[((k[0],hex(k[1])),v) for k,v in counts.most_common(40)])
    print("final list",[(hex(a),hex(i),t,b11,hex(p),hex(x)) for a,i,t,b11,p,x in walk(uc)])
    print("final hdr",rd(uc,LIST_VA,32).hex())
    print("last events")
    for a,name,r in events[-30:]:
        print(a,name,[hex(x) for x in r])
