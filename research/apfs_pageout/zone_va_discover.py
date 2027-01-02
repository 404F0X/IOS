"""Read-only target references for zone VA/submap publishers."""
import pathlib,sys,json
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'vm_upl_target'))
from inputs import *
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
targets={B+0x79d3b40,B+0xac1be10};strings=[]
for needle in(b'ksubmap[%s]: failed to make first entry (%d)\0',):
 at=raw.find(needle)
 while at>=0:
  for name,va,vm,fo,fs in segments:
   if fo<=at<fo+fs:targets.add(va+at-fo);strings.append(dict(text=needle.decode(),address=hex(va+at-fo)))
  at=raw.find(needle,at+1)
rows=[]
for name,va,vm,fo,fs in segments:
 if name.rstrip(b'\0')!=b'__TEXT_EXEC':continue
 for k in range(0,fs-64,4):
  w=int.from_bytes(raw[fo+k:fo+k+4],'little')
  if w&0x9f000000!=0x90000000:continue
  reg=w&31;imm=(((w>>5)&0x7ffff)<<2)|((w>>29)&3)
  if imm&(1<<20):imm-=1<<21
  page=((va+k)&~4095)+(imm<<12)
  if not any(t&~4095==page for t in targets):continue
  body=list(cs.disasm(raw[fo+k:fo+k+96],va+k))
  rows.append(dict(pc=hex(va+k),function=[hex(v)for v in bounds(va+k)],page=hex(page),
   words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str]for i in body]))
(OUT/'discovery.json').write_text(json.dumps(dict(strings=strings,references=rows),indent=2)+'\n')
print(json.dumps(dict(strings=strings,reference_count=len(rows),report=str(OUT/'discovery.json')),indent=2))


