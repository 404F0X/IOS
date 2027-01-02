import pathlib,struct
p=pathlib.Path('/mnt/f/QQ下载/zz/research_artifacts/apple-m4-ipados-17.6.1-20261202/vm-vfs-upl/evidence/target/kernelcache.macho')
r=p.read_bytes()
for t in (0xa76d300,0xa76d540):
 needle=struct.pack('<I',t-0x7004000);off=0
 while True:
  off=r.find(needle,off)
  if off<0:break
  print(hex(t),'FILE',hex(off),'VA?',hex(off+0x7004000),'around',r[off-24:off+16].hex());off+=1
for va in (0x7f64ff0,):
 off=va-0x7004000
 for k in range(5):
  w=struct.unpack_from('<Q',r,off+8*k)[0]
  print('table',hex(va+8*k),hex(w), 'target',hex((w&0xffffffff)+0x7004000), 'div',hex((w>>32)&0xffff),'auth',w>>63)
