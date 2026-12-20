import struct, os
BASE=0xF0100000
FW=os.path.expanduser("<your-firmware-file>")
def be32(b,o): return struct.unpack_from(">I",b,o)[0]
def parse(path=FW):
    buf=open(path,'rb').read(); assert buf[0]==0xB2
    hlen=be32(buf,1); end=5+hlen; off=end; regions=[]; name=None
    while off<len(buf):
        t=buf[off]
        if t==0xFF: off+=1; continue
        if t==0x54: h=off+4
        elif t==0x5D:
            raw=buf[off+24:off+36]; name=raw.split(b'\0')[0].decode('latin1'); h=off+36
        else: raise ValueError(hex(t),hex(off))
        lo=h+6 if t==0x54 else h+5
        ln=be32(buf,lo); addr=be32(buf,lo+4); ds=lo+9; data=buf[ds:ds+ln]
        if t==0x54 and regions and regions[-1][1]+len(regions[-1][2])==addr:
            regions[-1][2]+=data
        else:
            regions.append([name if t==0x5D else None,addr,bytearray(data)])
        off=ds+ln
    return regions
def image(name,path=FW):
    rs=[r for r in parse(path) if r[0]==name]
    r=max(rs,key=lambda r:len(r[2])); return r[1],bytes(r[2])
if __name__=="__main__":
    for n,a,d in parse(): print(n,hex(a),hex(len(d)))
