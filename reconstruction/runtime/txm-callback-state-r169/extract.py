import pathlib,struct,json
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
D=pathlib.Path(__file__).resolve().parent;R=D.parents[1];P=R.parent
for name,k,base,ranges,out in [('txm',P/'firmware/txm.iphoneos.release.im4p.payload',0xfffffff017000000,[(0x1c884,0x1c9f8),(0x24b68,0x24be8),(0x21ec0,0x21f14)],D),('sptm',P/'firmware/sptm.t8132.release.im4p.payload',0xfffffff027000000,[(0x6026c,0x602c4),(0x60b64,0x60bf4)],R/'monitors/txm-sptm-boundary-r170')]:
 ss=[];rows=[]
 with k.open('rb') as f:
  h=f.read(32)
  for _ in range(struct.unpack_from('<I',h,16)[0]):
   pos=f.tell();c,n=struct.unpack('<II',f.read(8))
   if c==25:ss.append(struct.unpack('<16sQQQQ',f.read(48)))
   f.seek(pos+n)
  for lo,hi in ranges:
   s=next(s for s in ss if s[1]<=base+lo and base+hi<=s[1]+s[4]);off=s[3]+base+lo-s[1];f.seek(off);b=f.read(hi-lo)
   rows += [dict(va=hex(i.address),file_offset=hex(off+i.address-base-lo),raw=i.bytes.hex(),instruction=i.mnemonic+' '+i.op_str) for i in Cs(CS_ARCH_ARM64,CS_MODE_ARM).disasm(b,base+lo)]
 (out/'raw.json').write_text(json.dumps(dict(image=str(k),size=k.stat().st_size,words=rows),indent=2)+'\n')
 print(name,len(rows));
 if name=='txm':print('\n'.join(r['va']+' '+r['instruction'] for r in rows if int(r['va'],16)>=base+0x24b68))
