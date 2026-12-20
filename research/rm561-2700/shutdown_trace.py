"""Trace RM-561 shutdown trigger: BTCS state setter f01c446a / f01c433a,
BT stack state f032a480/c066, dispatcher f032a494, stop f01c4048,
MTC unregister f0449eb6. Env: SKIP_DEREG=1 skips unregister assert path.
Run: TIMER=1 FREECNT=1 TICK_INSNS=250 QUIET=1 ../.venv/bin/python -u shutdown_trace.py [insns]
"""
import struct, sys, os, collections
import boot
from unicorn import *
from unicorn.arm_const import *

approx=[0]; events=[]; counts=collections.Counter(); cbus=collections.Counter(); cbus_last={}
adc=collections.Counter(); adc_last={}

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
def stack_rets(uc,sp,n=0x200):
    out=[]
    b=rd(uc,sp,n)
    for i in range(0,len(b)-3,4):
        v=struct.unpack_from('<I',b,i)[0]
        if 0xf0100000 <= (v&~1) < 0xf1300000:
            out.append((i,v))
    return out[:24]

HOOKS=[('bt_dispatch_a494',0xf032a494),('btcs_set_446a',0xf01c446a),
       ('btcs_reset_433a',0xf01c433a),('btcs_send_4424',0xf01c4424),
       ('btcs_stop_4048',0xf01c4048),('btcs_reg_43c6',0xf01c43c6),
       ('btcs_allstop_426e',0xf01c426e),('bt_setstate_c066',0xf032c066),
       ('bt_dcbc',0xf032dcbc),('bt_init_a5a0',0xf032a5a0),
       ('mtc_dereg',0xf0449eb6),('mtc_regwrap',0xf044b218),
       ('shutdown_reg_ccedc',0xf01ccedc),('shutdown_dereg_ccf0c',0xf01ccf0c),
       ('bt_activate_c07e',0xf032c07e),('bt_a68c',0xf032a68c),
       ('bt_c1c4',0xf032c1c4),('bt_cf3a',0xf032cf3a),('bt_cf9e',0xf032cf9e),
       ('bt_ced4',0xf032ced4),('bt_msg_cd56',0xf032cd56),
       ('bt_b09c',0xf032b09c),('bt_activate_a714',0xf032a714),
       ('bt_bf448',0xf01bf448),('bt_bf448_ret_a656',0xf032a656),
       ('bt_send_c6f8',0xf032c6f8),('bt_ae64',0xf032ae64),
       ('bt_task_recv_aac20',0xf01aac20),('bt_init_a614',0xf032a614),
       ('bt_trans_task_bf564',0xf01bf564),('bt_trans_sig_bf580',0xf01bf580),
       ('bt_err_bfb92',0xf01bfb92),('bt_cb_a57a',0xf032a57a),
       ('bt_cb_a664',0xf032a664),('bt_send_e17a',0xf032e17a),
       ('bt_c044a',0xf01c044a),('bt_trans_init_bf478',0xf01bf478),
       ('bt_send_b9_bf7b4',0xf01bf7b4),('bt_sigval_bf584',0xf01bf584),
       ('bt_c054e',0xf01c054e),('bt_uart_c0aa8',0xf01c0aa8)]

def install(uc):
    uc.hook_add(UC_HOOK_BLOCK, lambda u,a,s,d: approx.__setitem__(0,approx[0]+s//2))
    def mk(name):
        def h(u,address,size,data):
            r=[u.reg_read(x) for x in (UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_SP,UC_ARM_REG_LR)]
            counts[(name,r[5],r[0]&0xff)]+=1
            btcs=rd(u,0xd806794c,0x20).hex(); bt=rd(u,0xd80674ec,0x20).hex()
            ev=(approx[0],name,r,btcs,bt)
            if len(events)<8000: events.append(ev)
            # print all except potentially frequent cf3a/cf9e/ced4/dcbc after first 20
            if name in ('bt_cf3a','bt_cf9e','bt_ced4','bt_dcbc','bt_c1c4','bt_task_recv_aac20','bt_send_c6f8','bt_msg_cd56') and counts[(name,r[5],r[0]&0xff)]>60:
                return
            print(f"SD {approx[0]} {name} r0={r[0]:#x} r1={r[1]:#x} r2={r[2]:#x} r3={r[3]:#x} sp={r[4]:#010x} lr={r[5]:#010x}",flush=True)
            print(f"   btcs794c={btcs} bt74ec={bt}",flush=True)
            if name in ('bt_msg_cd56','bt_send_c6f8') and r[0]>0x1000:
                print(f"   msg32={rd(u,r[0],32).hex()}",flush=True)
            if name=='mtc_dereg' and os.environ.get('STOP_AT_DEREG'):
                u.emu_stop()
            print(f"   btstate74f4={rd(u,0xd80674f4,1).hex()} bt74ec+5={rd(u,0xd80674f1,1).hex()}",flush=True)
            if name in ('bt_dispatch_a494','btcs_set_446a','btcs_reset_433a','mtc_dereg','btcs_stop_4048'):
                print(f"   stack_rets={[(hex(o),hex(v)) for o,v in stack_rets(u,r[4])]}",flush=True)
                print(f"   stack64={rd(u,r[4],64).hex()}",flush=True)
        return h
    for name,addr in HOOKS:
        uc.hook_add(UC_HOOK_CODE, mk(name), begin=addr, end=addr+1)
    # CBUS + ADC aggregates (who polls power/battery, last time before shutdown)
    def cbus_h(u,address,size,data):
        rw='R' if address==0xf03d2bba else 'W'
        k=(rw,u.reg_read(UC_ARM_REG_R0),u.reg_read(UC_ARM_REG_R1),u.reg_read(UC_ARM_REG_LR))
        cbus[k]+=1; cbus_last[k]=(approx[0],u.reg_read(UC_ARM_REG_R2))
    for a in (0xf03d2bba,0xf03d2b66):
        uc.hook_add(UC_HOOK_CODE, cbus_h, begin=a, end=a+1)
    def adc_h(u,address,size,data):
        k=(u.reg_read(UC_ARM_REG_R0),u.reg_read(UC_ARM_REG_LR))
        adc[k]+=1; adc_last[k]=approx[0]
    uc.hook_add(UC_HOOK_CODE, adc_h, begin=0xf016670e, end=0xf016670f)
    # hw_reset logger caller chain
    def log_h(u,address,size,data):
        fmt=u.reg_read(UC_ARM_REG_R1)
        s=rd(u,fmt,64).split(b'\0')[0].decode('latin1','replace')
        if 'hw_reset' in s or 'reset' in s.lower() or 'shutdown' in s.lower() or 'power' in s.lower():
            print(f"SD {approx[0]} OSLOG {s!r} r2={u.reg_read(UC_ARM_REG_R2):#x} lr={u.reg_read(UC_ARM_REG_LR):#010x} sp={u.reg_read(UC_ARM_REG_SP):#010x} rets={[(hex(o),hex(v)) for o,v in stack_rets(u,u.reg_read(UC_ARM_REG_SP))]}",flush=True)
    uc.hook_add(UC_HOOK_CODE, log_h, begin=0xf03d2092, end=0xf03d2093)
    if os.environ.get('MSG_WATCH'):
        base=int(os.environ['MSG_WATCH'],16)
        def mw(u,access,address,size,value,data):
            if approx[0]>60000000:
                print(f"SD {approx[0]} MSGW addr={address:#010x} size={size} val={value:#x} pc={u.reg_read(UC_ARM_REG_PC):#010x} lr={u.reg_read(UC_ARM_REG_LR):#010x} sp={u.reg_read(UC_ARM_REG_SP):#010x}",flush=True)
            return True
        for b in (base, base-0xd8000000+0x18100000):
            uc.hook_add(UC_HOOK_MEM_WRITE, mw, begin=b, end=b+0x1f)
    if os.environ.get('BT_OK'):
        def bt_ok(u,address,size,data):
            print(f"SD {approx[0]} BT_OK bf98c forced 0 lr={u.reg_read(UC_ARM_REG_LR):#010x}",flush=True)
            u.reg_write(UC_ARM_REG_R0,0)
            u.reg_write(UC_ARM_REG_PC,u.reg_read(UC_ARM_REG_LR))
        uc.hook_add(UC_HOOK_CODE, bt_ok, begin=0xf01bf98c, end=0xf01bf98d)
    if os.environ.get('SKIP_DEREG'):
        def skip(u,address,size,data):
            print(f"SD {approx[0]} SKIP_DEREG r0={u.reg_read(UC_ARM_REG_R0):#x} r1={u.reg_read(UC_ARM_REG_R1):#x} lr={u.reg_read(UC_ARM_REG_LR):#010x}",flush=True)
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
    print(f"SDTRACE stop={st['stop']} approx={approx[0]} pc={st['pc']:#010x}")
    print("counts",[((k[0],hex(k[1]),hex(k[2])),v) for k,v in counts.most_common(60)])
    print("cbus (rw,dev,reg,lr) count last(approx,arg2)")
    for k,v in cbus.most_common(60):
        print(f"  {k[0]} dev={k[1]} reg={k[2]:#x} lr={k[3]:#010x} x{v} last={cbus_last[k]}")
    print("adc (ch,lr) count last")
    for k,v in adc.most_common(30):
        print(f"  ch={k[0]} lr={k[1]:#010x} x{v} last={adc_last[k]}")
    print("last events")
    for a,name,r,btcs,bt in events[-40:]:
        print(a,name,[hex(x) for x in r],btcs,bt)
