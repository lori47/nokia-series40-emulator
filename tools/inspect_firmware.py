#!/usr/bin/env python3
"""Inspect user-supplied Nokia BB5 firmware files. No firmware included."""
import argparse, hashlib, json, math, os, re, struct, sys
from collections import Counter
MAGICS=[(b'\x7fELF','ELF'),(b'PK\x03\x04','ZIP/JAR'),(b'\x1f\x8b','gzip'),(b'BZh','bzip2'),(b'\xfd7zXZ','xz'),(b'FIASCO','FIASCO container marker')]
def entropy(b):
 if not b:return 0.0
 c=Counter(b);n=len(b);return -sum((v/n)*math.log2(v/n) for v in c.values())
def strings(b,minlen=5,limit=80):
 out=[]
 for m in re.finditer(rb'[\x20-\x7e]{%d,}'%minlen,b):
  s=m.group().decode('ascii','replace')
  if any(k in s.lower() for k in ['nokia','rm-','series','mcusw','ppm','copyright','version','broadcom','bcm','java','midp']) or len(out)<15:
   out.append({'offset':m.start(),'text':s[:160]})
  if len(out)>=limit:break
 return out
def classify(name):
 n=name.lower()
 if '.mcusw' in n:return 'MCU main software (BB5)'
 if '.ppm' in n:return 'PPM language pack (BB5)'
 if '.image' in n or '.cnt' in n or 'ucp' in n:return 'CNT/content image (BB5)'
 if n.endswith(('.jar','.jad')):return 'Java ME app'
 return 'unknown / raw'
def sections(b,chunk=65536):
 out=[]
 for i in range(0,len(b),chunk):
  c=b[i:i+chunk];e=entropy(c);zero=c.count(0)/max(1,len(c))
  guess='compressed/encrypted-like' if e>7.5 else 'code/data-like' if e>5 else 'sparse/padding-like' if zero>.5 else 'structured/data-like'
  out.append({'offset':i,'size':len(c),'entropy':round(e,3),'zero_ratio':round(zero,3),'guess':guess})
 return out
def inspect(path):
 b=open(path,'rb').read()
 magic=[name for sig,name in MAGICS if b.startswith(sig) or sig in b[:4096]]
 # ARM vector guess: first 8 words plausible branch/load instructions
 words=struct.unpack('<8I',b[:32].ljust(32,b'\0'))
 return {'bb5':parse_bb5(b),'file':os.path.basename(path),'size':len(b),'classification':classify(path),'sha256':hashlib.sha256(b).hexdigest(),'md5':hashlib.md5(b).hexdigest(),'entropy':round(entropy(b),4),'magic':magic,'first32_hex':b[:32].hex(),'first_words_le':[hex(x) for x in words],'strings':strings(b),'sections_64k':sections(b)}

# --- BB5/FIASCO block parser (empirical, RM-709 08.75) ---
# File: 0xB2 + 14-byte pre-header, then TLVs (tag u8, len u8; tag 0xEE len u16BE)
# until tag 0xF7 (value contains total_blocks-1), then blocks:
#  data 0x54 0x01: subtype u16BE, 00 03 00, checksum u32LE-ish,
#    [image subtype 0x3015: 7 extra bytes], payload_len u16BE*256,
#    flash_addr u32BE*256, 2 tail bytes, payload
#  cert 0x5D 0x01: .. root-key-hash 16B @+8, name @+24 (12B, NUL-padded);
#    cert segment length is not in a plain field we found: resync to next
#    data/cert marker and report the whole segment size.
CERT_SIG=re.compile(rb'\x5d\x01..\x1b\x0d\x74\xc5',re.S)
DATA_SIG=re.compile(rb'\x54\x01..\x00\x03\x00',re.S)
def parse_bb5(b):
 if not b.startswith(b'\xb2'): return None
 tlvs=[];off=15
 while off+2<=len(b):
  tag=b[off]
  if tag==0xee:
   ln=struct.unpack('>H',b[off+1:off+3])[0];hdr=3
  else:
   ln=b[off+1];hdr=2
  data=b[off+hdr:off+hdr+ln]
  item={'offset':off,'tag':hex(tag),'length':ln}
  txt=''.join(chr(c) if 32<=c<127 else '.' for c in data)
  if sum(c.isalnum() or c in ' .-/()' for c in txt)>len(txt)*0.7 and ln>=4:item['text']=txt.strip()
  else:item['hex']=data.hex()
  tlvs.append(item);off+=hdr+ln
  if tag==0xf7:break
  if len(tlvs)>40:return {'error':'TLV chain too long','header_tlvs':tlvs}
 blocks=[]
 while off<len(b):
  if b[off:off+2]==b'\x54\x01':
   subtype=struct.unpack('>H',b[off+2:off+4])[0]
   lenoff=18 if subtype==0x3015 else 11;hdr=lenoff+8
   plen=struct.unpack('>H',b[off+lenoff:off+lenoff+2])[0]*256
   addr=struct.unpack('>I',b[off+lenoff+2:off+lenoff+6])[0]*256
   blocks.append({'index':len(blocks),'type':'data','offset':off,'total_size':hdr+plen,'header_size':hdr,'subtype':hex(subtype),'checksum_field':b[off+7:off+11].hex(),'payload_size':plen,'flash_addr':addr,'tail':b[off+hdr-2:off+hdr].hex()})
   off+=hdr+plen
  elif b[off:off+2]==b'\x5d\x01':
   cand=[m.start() for m in re.finditer(rb'\x54\x01..\x00\x03\x00|\x5d\x01..\x1b\x0d\x74\xc5',b[off+2:],re.S)]
   nxt=off+2+cand[0] if cand else len(b)
   blocks.append({'index':len(blocks),'type':'cert','offset':off,'total_size':nxt-off,'name':b[off+24:off+36].split(b'\0')[0].decode('ascii','replace'),'root_key_hash':b[off+8:off+24].hex(),'header_hex':b[off:off+8].hex()})
   off=nxt
  else:
   blocks.append({'index':len(blocks),'type':'unknown','offset':off,'hex':b[off:off+16].hex()});break
 data=[x for x in blocks if x['type']=='data'];certs=[x for x in blocks if x['type']=='cert']
 return {'pre_header_hex':b[:15].hex(),'header_tlvs':tlvs,'first_block_offset':tlvs[-1]['offset']+ (3 if tlvs[-1]['tag']=='0xee' else 2)+tlvs[-1]['length'] if tlvs else None,
  'block_count':len(blocks),'data_blocks':len(data),'cert_blocks':len(certs),
  'payload_bytes':sum(x['payload_size'] for x in data),
  'flash_addr_min':min((x['flash_addr'] for x in data),default=None),
  'flash_addr_max_end':max((x['flash_addr']+x['payload_size'] for x in data),default=None),
  'walk_end_offset':off,'file_size':len(b),'walk_exact_eof':off==len(b),
  'certs':certs,'blocks':blocks}

if __name__=='__main__':
 ap=argparse.ArgumentParser(description='Inspect user-supplied Nokia firmware (local only)');ap.add_argument('files',nargs='+');ap.add_argument('--json',action='store_true');ap.add_argument('--blocks',action='store_true',help='print every block');a=ap.parse_args()
 res=[inspect(f) for f in a.files]
 if a.json:print(json.dumps(res,indent=2))
 else:
  for r in res:
   print(f"\n{r['file']}  {r['size']} bytes  {r['classification']}\n SHA256 {r['sha256']}\n entropy {r['entropy']} magic {r['magic'] or '-'}\n first32 {r['first32_hex']}")
   for s in r['strings'][:20]:print(f"  @{s['offset']:#x} {s['text']}")
   print(' sections:',', '.join(f"{s['offset']//1024}K:{s['guess']}({s['entropy']})" for s in r['sections_64k'][:32]))
   bb=r.get('bb5')
   if bb and 'blocks' in bb:
    print(f" BB5 blocks {bb['block_count']} (data {bb['data_blocks']}, cert {bb['cert_blocks']}) payload {bb['payload_bytes']} flash {hex(bb['flash_addr_min'])}-{hex(bb['flash_addr_max_end'])} exact_eof {bb['walk_exact_eof']}")
    for t in bb['header_tlvs']:print(f"  TLV @{t['offset']:#x} tag {t['tag']} len {t['length']} {t.get('text',t.get('hex',''))}")
    for x in bb['blocks']:
     if a.blocks or x['type']=='cert' or x.get('payload_size')!=57344:
      print(f"  [{x['index']}] {x['type']} @{x['offset']:#x} total {x['total_size']} "+(f"plen {x['payload_size']} addr {hex(x['flash_addr'])} sub {x['subtype']}" if x['type']=='data' else f"name {x.get('name')} root {x.get('root_key_hash')}"))
