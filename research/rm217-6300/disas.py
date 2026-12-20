import sys,struct
from capstone import *
from common import image,BASE
_,img=image("MCUSW")
def dis(start,end,thumb=True):
    md=Cs(CS_ARCH_ARM, CS_MODE_THUMB if thumb else CS_MODE_ARM); md.detail=False; md.skipdata=True; md.skipdata_setup=('db',None,None)
    code=img[start-BASE:end-BASE]
    for i in md.disasm(code,start):
        extra=""
        # annotate literal loads thumb ldr rX,[pc,#]
        print(f"{i.address:08x} +{i.address-BASE:06x} {i.bytes.hex():8s} {i.mnemonic:8s} {i.op_str}{extra}")
if __name__=="__main__":
    s=int(sys.argv[1],16); e=int(sys.argv[2],16); th=len(sys.argv)<4 or sys.argv[3]!="arm"
    if s<BASE: s+=BASE; e+=BASE
    dis(s,e,th)
