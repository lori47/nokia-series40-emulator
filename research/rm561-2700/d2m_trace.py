"""Inject crafted D2M ring message(s) after DSP handshake (based on msg_trace DSP_HS).

Ring model (static, f04545d8/f0454652/f0454608):
 *D2M header must read 0x55555555 (DSP-ready/busy flag, MCU spins on it).
 *M2D header high16 = D2M read seq encoded vs 0x5555: pending = 0x5555-high16
   (mod 32, error if >16); pop cell idx = high16 & 0xf at D2M+4+idx*16,
   then MCU increments high16 (wraps >0x1f to 0) and doorbells 4.
   => DSP must renormalize high16=0x5555-remaining after doorbell 4; we do that.
 *M2D header low16 = M2D write seq vs 0x5555 similarly; on doorbell 1 we set
   low16=0x5555+m2d_count.
Cell 16B: msg[0..9] at cell[0..9] except cell[10]=subtype, cell[11]=type
 (small=0x04, large=0x06, ptrlist bit3), msg[10..13] at cell[12..15].
 ISI msg: [0]media [1]recvdev|objhi [2]senddev [3]resource [4..5]BE16 len=total-6
 [6]recvobj [7]sendobj [8]trans [9]msgid [10]sub ...
Env: D2M_MSGS=hex,hex,... (ISI msgs, small cells) D2M_DELAY=insns after stage2
     D2M_GAP=insns between msgs. Run like msg_trace with TIMER etc, no DSP_HS needed.
"""
import struct, sys, os, collections
import boot
from unicorn import *
from unicorn.arm_const import *

approx=[0]; counts=collections.Counter()
M2D_PA=0x08003800; D2M_PA=0x08003c00
MSGS=[bytes.fromhex(x) for x in os.environ.get('D2M_MSGS','12007cda000400000000').split(',') if x]
DELAY=int(os.environ.get('D2M_DELAY','1000000')); GAP=int(os.environ.get('D2M_GAP','2000000'))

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
    pa=xlate(uc,va); return bytes(uc.mem_read(pa,n)) if pa is not None else b''

def install(uc):
    hs={'start':None,'stage':0,'pending':0,'t2':None,'sent':0,'next':None,'m2d':0,'fb':0,'fb_nonff':0}
    uc.hook_add(UC_HOOK_BLOCK, lambda u,a,s,d: approx.__setitem__(0,approx[0]+s//2))
    def hdr(u):
        return struct.unpack('<I',u.mem_read(M2D_PA,4))[0]
    def set_hdr(u,lo=None,hi=None):
        h=hdr(u)
        if lo is not None: h=(h&0xffff0000)|(lo&0xffff)
        if hi is not None: h=(h&0x0000ffff)|((hi&0xffff)<<16)
        u.mem_write(M2D_PA,struct.pack('<I',h)); return h
    def inject(u,num):
        cpsr=u.reg_read(UC_ARM_REG_CPSR)
        if cpsr&0x80: return False
        hs['pending']=num; pc=u.reg_read(UC_ARM_REG_PC)
        u.reg_write(UC_ARM_REG_CPSR,(cpsr&~0x3f)|0x12|0x80)
        try: u.reg_write(UC_ARM_REG_SPSR,cpsr)
        except Exception: pass
        u.reg_write(UC_ARM_REG_LR,pc+4); u.reg_write(UC_ARM_REG_PC,0xffff0018)
        print(f"D2M {approx[0]} inject IRQ{num} from pc={pc:#010x} hdr={hdr(u):#010x}",flush=True)
        return True
    def send_msg(u,msg):
        # one pending: high16=0x5554, cell idx 4
        cell=bytearray(16)
        cell[0:10]=msg[0:10].ljust(10,b'\0')
        cell[10]=0; cell[11]=0x04  # subtype 0, small
        cell[12:16]=msg[10:14].ljust(4,b'\0')
        u.mem_write(D2M_PA,struct.pack('<I',0x55555555))
        u.mem_write(D2M_PA+4+4*16,bytes(cell))
        set_hdr(u,hi=0x5554)
        print(f"D2M {approx[0]} queue msg={msg.hex()} cell={bytes(cell).hex()} hdr={hdr(u):#010x}",flush=True)
        return inject(u,19)
    def block(u,address,size,data):
        if hs['start'] is None: return
        if hs['stage']>=2:
            try: u.mem_write(D2M_PA,struct.pack('<I',0x55555555))
            except Exception: pass
        if hs['stage']==0 and approx[0]>hs['start']+1000000:
            if inject(u,23): hs['stage']=1; hs['t1']=approx[0]
        elif hs['stage']==1 and approx[0]>hs.get('t1',0)+2000000:
            if inject(u,23): hs['stage']=2; hs['t2']=approx[0]; hs['next']=approx[0]+DELAY
            print(f"D2M stage2 hdr={hdr(u):#010x} m2dcell0={bytes(u.mem_read(M2D_PA,32)).hex()} d2m={bytes(u.mem_read(D2M_PA,32)).hex()}",flush=True)
        elif hs['stage']==2 and hs['sent']<len(MSGS) and approx[0]>hs['next']:
            if send_msg(u,MSGS[hs['sent']]):
                hs['sent']+=1; hs['next']=approx[0]+GAP
    uc.hook_add(UC_HOOK_BLOCK,block)
    def mread(u,access,address,size,value,data):
        if address==0x40000008 and hs['pending']:
            u.mem_write(address,struct.pack('<I',hs['pending']))
        return True
    uc.hook_add(UC_HOOK_MEM_READ,mread,begin=0x40000008,end=0x4000000b)
    def mwrite(u,access,address,size,value,data):
        if address==0x20040284:  # doorbell
            print(f"D2M {approx[0]} doorbell val={value:#x} pc={u.reg_read(UC_ARM_REG_PC):#010x} hdr={hdr(u):#010x}",flush=True)
            if value==4:  # D2M popped: renormalize pending=0
                print(f"D2M {approx[0]} renormalize hi=0x5555 (was {hdr(u)>>16:#x})",flush=True); set_hdr(u,hi=0x5555)
            if value==1:
                hs['m2d']+=1; set_hdr(u,lo=0x5555+hs['m2d'])
                print(f"D2M {approx[0]} M2D#{hs['m2d']} cells={bytes(u.mem_read(M2D_PA,4+16*6)).hex()}",flush=True)
        if address==0x20040288:
            print(f"D2M {approx[0]} ack val={value:#x}",flush=True)
        if address in (0x20101000,0x20100800): hs['pending']=0
        return True
    uc.hook_add(UC_HOOK_MEM_WRITE,mwrite,begin=0x20040280,end=0x2004028f)
    uc.hook_add(UC_HOOK_MEM_WRITE,mwrite,begin=0x20100800,end=0x2010100f)
    def fb(u,access,address,size,value,data):
        hs['fb']+=1
        if value not in (0,0xffffffff,0xffff): hs['fb_nonff']+=1
        return True
    uc.hook_add(UC_HOOK_MEM_WRITE,fb,begin=0x1816ed58,end=0x181a7157)
    hs['fbref']=hs
    def mk(name,showmsg=False):
        def h(u,address,size,data):
            r=[u.reg_read(x) for x in (UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_LR)]
            counts[(name,r[4])]+=1
            if counts[(name,r[4])]<=20 or name in ('dereg','reg','btcs_set','runlevel','isi_proc','ch6','signal10e'):
                extra=''
                if showmsg and r[0]>0x10000:
                    extra=f" msg={rd(u,r[0],32).hex()}"
                print(f"D2M {approx[0]} {name} r0={r[0]:#x} r1={r[1]:#x} r2={r[2]:#x} r3={r[3]:#x} lr={r[4]:#010x}{extra}",flush=True)
        return h
    for name,addr,sm in [('mdi_init',0xf0453c24,0),('dsp_start',0xf0454400,0),
            ('hs1',0xf0453bf8,0),('hs2',0xf0453b74,0),('irq19',0xf0453aa4,0),
            ('ch6',0xf04536de,0),('isi_proc',0xf0453676,1),('isi_route',0xf0455f54,1),
            ('dereg',0xf0449eb6,0),('reg',0xf0449f4a,0),('disp',0xf0449ffc,0),
            ('btcs_set',0xf01c446a,0),('btcs_433a',0xf01c433a,0),('runlevel',0xf032a494,0),
            ('dist_loop',0xf04537c0,0),('hw_reset',0xf029a208,0)]:
        uc.hook_add(UC_HOOK_CODE,mk(name,sm),begin=addr,end=addr+1)
    def sig(u,address,size,data):
        if u.reg_read(UC_ARM_REG_R0)==0x10e:
            print(f"D2M {approx[0]} signal10e lr={u.reg_read(UC_ARM_REG_LR):#010x}",flush=True)
    uc.hook_add(UC_HOOK_CODE,sig,begin=0xf04ecd08,end=0xf04ecd09)
    install.hs=hs

_RealUc=Uc
def _make(arch,mode):
    uc=_RealUc(arch,mode); orig=uc.emu_start
    def start(begin,until,timeout=0,count=0):
        install(uc); return orig(begin,until,timeout=timeout,count=count)
    uc.emu_start=start; return uc
boot.Uc=_make

if __name__=='__main__':
    n=int(sys.argv[1]) if len(sys.argv)>1 else 90000000
    st=boot.run(boot.default_cfg(),n,verbose=False)
    hs=install.hs
    print(f"D2MTRACE stop={st['stop']} approx={approx[0]} pc={st['pc']:#010x} sent={hs['sent']}/{len(MSGS)} m2d={hs['m2d']} fb_writes={hs['fb']} fb_nonff={hs['fb_nonff']}")
    print("counts",[((k[0],hex(k[1])),v) for k,v in counts.most_common(40)])
