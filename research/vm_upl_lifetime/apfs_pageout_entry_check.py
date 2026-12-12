"""New APFS suffix from the retained registered vnode_pageout callee Frame."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
import vnode_pageout_bus_check as prior
from vnode_pageout_bus_check import B,KC,U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM

HERE=Path(__file__).resolve().parent
ENTRY=B+0xa74492c
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in
  'value stop missing width reads writes actions calls sp argument_record vnode mount volume fsnode initial_flags'.split()]+[
  ('status',C.c_uint),('returned',C.c_uint)]

def derive(parent):
 name='registered-default-pager-operation-predecessor'
 c=copy.deepcopy(load(parent/(name+'-pageout-input.json.gz')))
 t=load(parent/(name+'-pageout-target.json.gz'));f=t['frame']
 assert f['pc']==ENTRY
 c.update(name='actual-registered-APFS-entry-missing-mount',entry=f['pc'],
  registers=f['x'],sp=f['sp'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28,
  blocks=t['blocks'],method_return=f['x'][30],boundaries=[],
  retained_parent=str(parent/(name+'-pageout-target.json.gz')),
  parent_words_reexecuted=0,new_RAM=0,new_CPU=0,
  apfs_profile=7,private_stack=[prior.vr.STACK,prior.vr.STACK+0x4000])
 c['provenance']+=['new suffix starts at actual unretired A74492C callee Frame; no pageout or operation-registration prefix replay',
  'same component vnode has references and a published operation vector; insmntque/mount association has not run',
  'NULL mount and NULL fsnode remain actual publisher outputs; no mounted filesystem inode or volume is added']
 return c

def source(k):
 spans=[(ENTRY,B+0xa7451a0),(B+0x81d0fb0,B+0x81d0fd8),
  (B+0x81cff4c,B+0x81cff58),(B+0x81d10b0,B+0x81d10bc)]
 w={};d={};rows=[];cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
 for lo,hi in spans:
  for pc in range(lo,hi,4):
   raw=k.word(pc)[0];insn=next(cs.disasm(raw,pc));w[pc]=raw;d[pc]=(insn.mnemonic,insn.op_str)
   rows.append([pc,raw.hex(),insn.mnemonic,insn.op_str])
 return w,d,dict(spans=spans,words=rows,source='target21G93 KC; original APFS prefix and exact XNU vnode accessors')

def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];strict=[];calls=[]
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  data=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(data,'little');accesses.append(['r',pc,a,n,data.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  data=(v&((1<<(8*n))-1)).to_bytes(n,'little');cells.update(enumerate(data,a));accesses.append(['w',pc,a,n,data.hex()]);return 1
 @Action
 def action(_,kind,pc,word,out):strict.append([3,pc,word,0]);return 0
 @Invoke
 def invoke(_,p,out):
  q=p.contents;calls.append(dict(pc=q.pc,target=q.target,arguments=list(q.arguments),mask=q.defined_argument_mask,return_pc=q.return_pc))
  out.contents.status=4;out.contents.stop=q.target;out.contents.missing=q.target
  strict.append([4,q.target,q.target,0]);return 0
 bus=Bus(None,read,read,write,action);r=Result()
 lib.apfs_pageout_entry_reference(C.byref(bus),(U*31)(*c['registers']),c['sp'],c['method_return'],c['apfs_profile'],invoke,None,C.byref(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,stop=r.stop,strict=strict,result=prior.vr.pl.serial(r),
  accesses=accesses,calls=calls,architecture_events=[],Device=[],
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 p.add_argument('--parent',type=Path,default=Path('../../vfs-vnode-pageout-registered'))
 p.add_argument('--output',type=Path,default=Path('../../apfs-pageout-entry'))
 p.add_argument('--compare-only',action='store_true',help='compare saved original/C, including escaped caller arguments; execute no guest or C')
 a=p.parse_args();a.output.mkdir(exist_ok=True,parents=True);o=a.output
 if not(o/'experiment.json').exists():save(o/'experiment.json',dict(hypothesis='retained vnode without insmntque returns NULL mount and faults at vfs_fsprivate+8F8 before fsnode access',
  expected_stop=hex(B+0x81cff50),expected_missing=hex(0x8f8),new_inputs='none; exact callee Frame/Bus from saved original caller',
  native_mount_or_inode=False,parent_words_reexecuted=0))
 ip=o/'input.json.gz'
 if not ip.exists():compressed(ip,derive(a.parent))
 c=load(ip);k=KC(a.kernel);w,d,receipt=source(k)
 if not(o/'source.json').exists():save(o/'source.json',receipt)
 tp=o/'actual-APFS-entry-target.json.gz'
 if not tp.exists():compressed(tp,prior.raw(c,w,d))
 t=load(tp) # The original target is persisted before compilation/comparison.
 co=o/'C';co.mkdir(exist_ok=True);so=co/'reference.so'
 cp=co/'C-target.json.gz'
 if a.compare_only:assert cp.exists(),'compare-only requires the saved C result'
 else:
  command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'apfs_pageout_entry.c'),'-o',str(so)]
  build=subprocess.run(command,capture_output=True,text=True);(co/'build.log').write_text(build.stdout+build.stderr)
  assert not build.returncode,build.stderr
  lib=C.CDLL(str(so.resolve()));lib.apfs_pageout_entry_reference.argtypes=[C.POINTER(Bus),C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
  if not cp.exists():compressed(cp,reference(lib,c))
 g=load(cp);lo,hi=c['private_stack'];record=c['registers'][0]
 private=lambda x:lo<=x<hi and not record<=x<record+0x40
 def beats(rows):
  return[[m,pc,addr+j,min(8,n-j),data[2*j:2*(j+min(8,n-j))]]for m,pc,addr,n,data in rows if not private(addr)for j in range(0,n,8)]
 ga,ta=beats(g['accesses']),beats(t['accesses']);gm,tm=memory(g['blocks']),memory(t['blocks'])
 delta={}
 if ga!=ta:
  i=next((i for i,(x,y)in enumerate(zip(ga,ta))if x!=y),min(len(ga),len(ta)))
  delta=dict(index=i,C=ga[max(i-2,0):i+5],original=ta[max(i-2,0):i+5],counts=[len(ga),len(ta)])
 ram=[hex(x)for x in gm if not private(x)and gm[x]!=tm[x]]
 save(co/'difference.json',dict(accesses=delta,RAM=ram[:24],C=g['result'],original_strict=t['strict']))
 assert not delta,delta
 assert not ram,ram[:24]
 assert(g['status'],g['stop'],g['strict'])==(t['status'],t['stop'],t['strict'])
 assert not g['architecture_events']and not t['architecture_events']
 assert g['Device']==t['Device']==[]
 assert t['stop']==B+0x81cff50 and t['strict']==[[1,B+0x81cff50,0x8f8,8]]
 checks=dict(status='PASS_RETAINED_APFS_ENTRY_MISSING_MOUNT',new_original_words=t['instructions'],
  reads=sum(x[0]=='r'for x in ga),writes=sum(x[0]=='w'for x in ga),RAM_bytes=sum(not private(x)for x in gm),
  stop=hex(t['stop']),strict=t['strict'],defined_ABI='pending/status and persistent Bus effects; private callee-save Frame excluded',
  parent_prefix_words_reexecuted=0,new_RAM=0,new_CPU=0,successful_callee_services=0,
  first_dependency='actual mount association at vnode+D8, then mount.fsprivate+8F8; vnode+E0 fsnode remains zero')
 checks['escaped_VNOP_record_compared']=True
 checks['compare_only_mode']=a.compare_only
 if a.compare_only:
  for path in(o/'checks.json',co/'checks.json'):
   prior=path.with_name('checks-before-escaped-record.json')
   if path.exists()and not prior.exists():prior.write_bytes(path.read_bytes())
 save(co/'checks.json',checks);save(o/'checks.json',checks)
 compressed(o/'checkpoint.json.gz',dict(frame=t['frame'],strict_before_frame=t['strict_before_frame'],blocks=t['blocks'],architecture=c['architecture'],checks=checks))
 print(checks)
if __name__=='__main__':main()
