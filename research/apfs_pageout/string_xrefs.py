"""Find existing ADRP/ADD references to explicit target string bytes."""
import os,sys,pathlib
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'vm_upl_target'))
from inputs import *
needle=os.environ.get('STRING','bdevvp').encode();off=0;targets={}
while True:
 off=raw.find(needle,off)
 if off<0:break
 for name,va,vm,fo,fs in segments:
  if fo<=off<fo+fs:targets[va+off-fo]=off
 off+=1
print('STRINGS',[(hex(v),hex(o)) for v,o in targets.items()])
for name,va,vm,fo,fs in segments:
 if name.rstrip(b'\0')!=b'__TEXT_EXEC':continue
 for k in range(0,fs-24,4):
  w=int.from_bytes(raw[fo+k:fo+k+4],'little')
  if w&0x9f000000!=0x90000000:continue
  reg=w&31;imm=(((w>>5)&0x7ffff)<<2)|((w>>29)&3)
  if imm&(1<<20):imm-=1<<21
  page=((va+k)&~4095)+(imm<<12)
  if not any(v&~4095==page for v in targets):continue
  for d in range(4,24,4):
   ins=int.from_bytes(raw[fo+k+d:fo+k+d+4],'little')
   if ins&0xff000000==0x91000000 and (ins>>5)&31==reg:
    addr=page+((ins>>10)&0xfff)*(4096 if ins&(1<<22) else 1)
    if addr in targets:print(hex(va+k),hex(va+k+d),hex(addr))
