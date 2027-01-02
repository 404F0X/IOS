import pathlib,struct,json
D=pathlib.Path(__file__).resolve().parent; P=D.parents[2]
b=(P/'firmware/sptm.t8132.release.im4p.payload').read_bytes()
segs=[]; sections=[];o=32
for _ in range(struct.unpack_from('<I',b,16)[0]):
 c,n=struct.unpack_from('<II',b,o)
 if c==25:
  name=b[o+8:o+24].rstrip(b'\0').decode();va,vs,fo,fs=struct.unpack_from('<QQQQ',b,o+24);prot=struct.unpack_from('<I',b,o+60)[0];segs.append((name,va,vs,fo,fs,prot))
  for j in range(struct.unpack_from('<I',b,o+64)[0]):
   p=o+72+j*80;sn=b[p:p+16].rstrip(b'\0').decode();sv,ss,sf=struct.unpack_from('<QQI',b,p+32);r1=struct.unpack_from('<I',b,p+68)[0];sections.append((sn,sv,ss,sf,r1))
 o+=n
print(segs);print([s for s in sections if 'chain' in s[0]])
