"""Bounded target experiment: arm_init and at most two direct call levels."""
from pathlib import Path
import struct,bisect,json,resource,ast,types,argparse
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
R=Path(__file__).resolve().parent; B=0xfffffe0000000000
parser=argparse.ArgumentParser();parser.add_argument('--artifact-root',type=Path,required=True)
P=parser.parse_args().artifact_root.resolve(); F=P/'reconstruction/firmware-runtime'
resource.setrlimit(resource.RLIMIT_CPU,(30,30))
raw=(P/'vm-vfs-upl/evidence/target/kernelcache.macho').read_bytes()
o=0x8020; segments=[]; fs=None
for _ in range(struct.unpack_from('<I',raw,0x8010)[0]):
 cmd,n=struct.unpack_from('<II',raw,o)
 if cmd==0x19:
  name,va,vs,off,size=struct.unpack_from('<16sQQQQ',raw,o+8);prot=struct.unpack_from('<i',raw,o+60)[0]
  segments.append((va,vs,off,size,prot,name.rstrip(b'\0').decode()))
 if cmd==0x26: fs=struct.unpack_from('<II',raw,o+8)
 o+=n
starts=[];cur=next(s[0] for s in segments if s[2]==0x8000);v=shift=0
for byte in raw[fs[0]:sum(fs)]:
 v|=(byte&127)<<shift
 if byte&128:shift+=7;continue
 if not v:break
 cur+=v;starts.append(cur);v=shift=0
cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.skipdata=True
def words(lo,hi):
 for va,vs,off,size,prot,name in segments:
  if va<=lo and hi<=va+size:
   return [dict(pc=hex(i.address),raw=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str) for i in cs.disasm(raw[off+lo-va:off+hi-va],lo)]
 raise ValueError(hex(lo))
def bounds(pc):
 i=bisect.bisect_right(starts,pc); return starts[i-1],starts[i]
def read(va,n):
 s=next(s for s in segments if s[0]<=va and va+n<=s[0]+s[3]);return raw[s[2]+va-s[0]:s[2]+va-s[0]+n]
def fixups():
 path=F/'sep-ap-request-r58/fixups.py'
 node=next(n for n in ast.parse(path.read_text()).body if isinstance(n,ast.FunctionDef) and n.name=='members')
 # Existing format8 parser uses the collection's linear mapping for all
 # filesets, while ordinary reads above remain inner-kernel segment aware.
 ns=dict(struct=struct,source=types.SimpleNamespace(data=raw,read=lambda a,n:raw[a-B-0x7004000:a-B-0x7004000+n]))
 exec(compile(ast.Module(body=[node],type_ignores=[]),str(path),'exec'),ns)
 return ns['members']()
if __name__=='__main__':
 destinations={B+0x814f68c,B+0x872d778}; callers=[]
 for va,vs,off,size,prot,name in segments:
  if not prot&4:continue
  for pos in range(0,size-3,4):
   w=struct.unpack_from('<I',raw,off+pos)[0]
   if w&0x7c000000 != 0x14000000:continue
   delta=w&0x3ffffff
   if delta&0x2000000:delta-=0x4000000
   target=va+pos+4*delta
   if target in destinations:
    lo,hi=bounds(va+pos); callers.append(dict(pc=hex(va+pos),target=hex(target),entry=hex(lo),end=hex(hi),kind='BL' if w&0x80000000 else 'B'))
 spans={(B+0x814f68c,B+0x814fedc)}|{bounds(int(x['pc'],16)) for x in callers}
 # Only the two startup callees directly present in arm_init; no recursion.
 spans|={bounds(B+x) for x in (0x8730bb0,0x8730c94)}
 fx=fixups();table=[]
 for va in range(B+0xac6f258,B+0xac7f728,24):
  subsystem,rank,func,arg=struct.unpack('<IIQQ',read(va,24))
  table.append(dict(va=hex(va),subsystem=subsystem,rank=rank,func=fx.get(va+8),arg=fx.get(va+16),raw=read(va,24).hex()))
 pointer_sites=[x for x in table if x['func'] and x['func']['target']==B+0x872d778]
 # Retain the new connections and CPU-origin slices, not the frozen 540-word
 # implementation or a second copy of the entire startup registry.
 evidence_spans=(spans-{(B+0x814f68c,B+0x814fedc)})|{(B+lo,B+hi) for lo,hi in ((0x814f6a8,0x814f6b0),(0x814f730,0x814f818),(0x814f980,0x814fa50),(0x814fab0,0x814fac0),(0x814fb80,0x814fb90))}
 out=dict(callers=callers,startup_pointer_sites=pointer_sites,table_summary=dict(start=hex(B+0xac6f258),end=hex(B+0xac7f728),count=len(table),first=table[0]),functions=[dict(entry=hex(lo),end=hex(hi),words=words(lo,hi)) for lo,hi in sorted(evidence_spans)])
 (R/'discovery.json').write_text(json.dumps(out,indent=2))
 (R/'discovery.asm').write_text('\n\n'.join('\n'.join(f"{w['pc']}: {w['asm']}" for w in words(lo,hi)) for lo,hi in sorted(evidence_spans)))
 print(json.dumps(dict(callers=callers,startup_pointer_sites=pointer_sites,spans=[(hex(lo),hex(hi)) for lo,hi in sorted(spans)]),indent=2))
