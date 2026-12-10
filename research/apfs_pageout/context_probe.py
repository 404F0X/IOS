import json,pathlib,struct
s=json.loads(pathlib.Path('runs/apfs-container/continued-container-state.json').read_text())
print('frame',s['frame'])
mem={int(k,16):bytes.fromhex(v) for k,v in s['memory'].items()};overlay={int(k,16):v for k,v in s['image_overlay'].items()}
r=pathlib.Path('/mnt/f/QQ下载/zz/research_artifacts/apple-m4-ipados-17.6.1-20261202/vm-vfs-upl/evidence/target/kernelcache.macho').read_bytes()
for a,n in ((0xfffffe0007ad98e0,0x40),(0x97000,0x40),(0xfffffe000ab60f40+101*0xc0,0x50),(0xd0040,0x60)):
 data=[]
 for p in range(a,a+n):
  m=next(((b,v) for b,v in mem.items() if b<=p<b+len(v)),None)
  data.append(m[1][p-m[0]] if m else overlay.get(p,r[p-0xfffffe0007004000]))
 print(hex(a),bytes(data).hex())
