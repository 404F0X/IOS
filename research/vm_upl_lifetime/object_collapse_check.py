"""New collapse-only originals, then independent persistent-Bus C comparison."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ane_ap_notify'))
from driver_shared_resource import B,KC,STACK,SP,original
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from mmu_runtime_callbacks_check import load,save
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed
from mmu_runtime_device_chain_check import plain
from mmu_runtime_environment_check import Call,Invoke
ENTRY=B+0x80e8418;ELIGIBLE=B+0x80e85c4;COLLAPSE=B+0x80e86b4
OBJECT=B+0x15730000;BACK=B+0x15740000;THIRD=B+0x15760000;PAGE=B+0x15770000
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in 'value stop missing width reads writes original object backing hint'.split()]+[
  ('status',C.c_uint),('returned',C.c_uint),('reached_boundary',C.c_uint)]
def memory(blocks):return{r['address']+i:v for r in blocks for i,v in enumerate(bytes.fromhex(r['data']))}
def put(c,a,n,v):
 r=next(r for r in c['blocks']if r['address']<=a and a+n<=r['address']+len(bytes.fromhex(r['data'])))
 data=bytearray.fromhex(r['data']);off=a-r['address'];data[off:off+n]=(v&((1<<(8*n))-1)).to_bytes(n,'little');r['data']=data.hex()
def add(c,a,n,v=0):c['blocks'].append(dict(address=a,data=(v.to_bytes(n,'little')).hex()))
def cases(parent):
 path=parent/'page-overwrite-through-empty-with-pageability-target.json.gz';t=load(path);f=t['frame'];assert f['pc']==ENTRY
 c=dict(name='actual-abort-collapse-native-counter-missing',entry=ENTRY,registers=list(f['x']),sp=f['sp'],
  initial_nzcv=f['nzcv']<<28,blocks=copy.deepcopy(t['blocks']),boundaries=[f['x'][30]],
  source='exact retained pageability abort Frame and current Bus RAM; no additional inputs',new_inputs=[])
 if 'q'in f:c['initial_q']=f['q']
 rows=[c]
 def counters(c):
  add(c,B+0xabe9db0,0x38);c['new_inputs'].append('explicit diagnostic-counter storage zero, not native startup')
 def comparison(c):
  add(c,B+0xab5d048,8);c['new_inputs'].append('explicit kernel_object comparison value NULL, not native global producer')
 def tunable(c,v=0):
  add(c,B+0xab2e370,4,v);c['new_inputs'].append('explicit compressor-collapse tunable '+str(v))
 def fresh(name,base=c):
  q=copy.deepcopy(base);q['name']=name;rows.append(q);return q
 q=fresh('actual-object-explicit-diagnostic-counters');counters(q)
 q=fresh('full-explicit-shadow-native-kernel-object-missing');counters(q);put(q,OBJECT+0x48,8,BACK)
 q=fresh('full-explicit-shadow-true-shared-lock',q);comparison(q)
 def body(name,exclusive=0,entry=ELIGIBLE):
  q=copy.deepcopy(c);q.update(name=name,entry=entry,sp=f['sp']-0xd0,
   source='new explicit lock-held interior function ABI on retained Bus; no native lock/thread/zone provenance',
   boundaries=[B+0x80e8d64],new_inputs=['explicit object/backing field and lock-held register ABI'])
  counters(q);comparison(q);x=q['registers'];x[19]=OBJECT+0x58;x[21]=BACK;x[23]=OBJECT;x[24]=BACK;x[28]=OBJECT+0x48;x[29]=q['sp']+0xc0
  for a,n,v in[(OBJECT+0x18,8,0x8000),(OBJECT+0x2c,4,2),(OBJECT+0x48,8,BACK),(OBJECT+0x58,8,0x4000),
   (OBJECT+0x74,2,0),(OBJECT+0x78,4,0),(OBJECT+0x7c,4,0x18800),(OBJECT+0x98,8,(1<<64)-1),
   (BACK,4,(BACK-B)>>6),(BACK+0x18,8,0xc000),(BACK+0x28,4,3),(BACK+0x2c,4,0),(BACK+0x38,8,OBJECT),
   (BACK+0x48,8,0),(BACK+0x50,8,0),(BACK+0x58,8,0x8000),(BACK+0x60,8,0),(BACK+0x68,8,0),
   (BACK+0x74,2,0),(BACK+0x78,4,0),(BACK+0x7c,4,0x18800),
   (q['sp']+0x40,8,0),(q['sp']+0x4c,4,1),(q['sp']+0x50,8,OBJECT),(q['sp']+0x5c,4,exclusive),
   (q['sp']+0x60,8,OBJECT+0x58)]:put(q,a,n,v)
  rows.append(q);return q
 body('shared-pass-retry-before-bypass')
 body('exclusive-covered-bypass-writers',1)
 q=body('exclusive-two-refs-unnamed',1);put(q,BACK+0x28,4,2)
 q=body('exclusive-two-refs-named-activity-stability',1);put(q,BACK+0x28,4,2);put(q,BACK+0x7c,4,0x418800)
 q=body('exclusive-grandparent-needs-real-reference-lock',1);add(q,THIRD,0xb0);put(q,BACK+0x48,8,THIRD)
 for name,addr,n,value in[
  ('object-paging-descend',OBJECT+0x74,2,1),('object-activity-descend',OBJECT+0x78,4,1),
  ('external-backing-descend',BACK+0x7c,4,0x18000),('backing-paging-descend',BACK+0x74,2,1),
  ('backing-activity-descend',BACK+0x78,4,1),('purgable-panic-real-call',OBJECT+0x7c,4,0x8800)]:
  q=body(name);put(q,addr,n,value)
 q=body('backing-is-copy-object-descend');add(q,THIRD,0xb0);put(q,BACK+0x48,8,THIRD);put(q,THIRD+0x38,8,BACK)
 q=body('single-ref-native-compressor-flag-missing');put(q,BACK+0x28,4,1)
 q=body('single-ref-exclusive-retry-unlock');put(q,BACK+0x28,4,1);tunable(q)
 q=body('partial-object-pager-created-descend');put(q,OBJECT+0x2c,4,0);put(q,OBJECT+0x7c,4,0x18840)
 q=body('partial-empty-backing-bypass-writers',1);put(q,OBJECT+0x2c,4,0)
 q=body('partial-backing-real-page-lookup');put(q,OBJECT+0x2c,4,0);put(q,BACK+0x2c,4,1)
 q=body('partial-backing-real-compressor-query');put(q,OBJECT+0x2c,4,0);put(q,BACK+0x50,8,THIRD);put(q,BACK+0x7c,4,0x1c800)
 q=body('empty-exclusive-collapse-rewires-before-real-unlock',1,COLLAPSE);tunable(q)
 q=body('empty-exclusive-collapse-adds-shadow-offset',1,COLLAPSE);tunable(q);put(q,BACK+0x48,8,THIRD)
 q=body('empty-exclusive-collapse-transfers-pager-fields',1,COLLAPSE);tunable(q)
 for a,n,v in[(BACK+0x50,8,THIRD),(BACK+0x60,8,0x12340000),(BACK+0x68,8,THIRD+0x100),(BACK+0x7c,4,0x1c9c0),
  (OBJECT+0x50,8,0)]:put(q,a,n,v)
 q=body('exclusive-collapse-real-compressor-transfer',1,COLLAPSE);tunable(q,1);put(q,OBJECT+0x50,8,THIRD);put(q,BACK+0x50,8,THIRD+0x100)
 for name,off in [('resident-page-rename-dependency',0x4000),('resident-outside-window-real-free',0)]:
  q=body(name,1,COLLAPSE);add(q,PAGE,0x34);put(q,BACK,4,(PAGE-B)>>6);put(q,PAGE+0x18,8,off)
 q=body('packed-page-array-base-native-missing',1,COLLAPSE);put(q,BACK,4,0x80000001)
 return rows
def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];strict=[];calls=[]
 @Read
 def read(_,pc,a,n,value):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  data=bytes(cells[a+j]for j in range(n));value[0]=int.from_bytes(data,'little');accesses.append(['r',pc,a,n,data.hex()]);return 1
 @Write
 def write(_,pc,a,n,value):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  data=value.to_bytes(n,'little');cells.update(enumerate(data,a));accesses.append(['w',pc,a,n,data.hex()]);return 1
 @Action
 def action(_,kind,pc,operand,value):strict.append([3,pc,operand,0]);return 0
 @Invoke
 def invoke(_,ptr,result):
  calls.append(plain(ptr.contents));r=result.contents;r.status=4;r.stop=ptr.contents.target;r.missing=r.stop;r.returned=0
  strict.append([4,r.stop,r.stop,0]);return 0
 bus=Bus(None,read,read,write,action);r=Result();x=(U*31)(*c['registers'])
 status=lib.upl_object_collapse_reference(C.byref(bus),c['entry'],x,c['sp'],invoke,None,C.byref(r))
 return dict(status=status,result=plain(r),accesses=accesses,strict=strict,calls=calls,
  blocks=[dict(address=p['address'],data=bytes(cells[p['address']+j]for j in range(len(bytes.fromhex(p['data'])))).hex())for p in c['blocks']])
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--parent',type=Path,default=Path('../../upl-abort-finish/pageability'))
 p.add_argument('--output',type=Path,default=Path('../../upl-object-collapse'));p.add_argument('--reference-name',default='C')
 p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 p.add_argument('--targets-only',action='store_true');a=p.parse_args();a.output.mkdir(exist_ok=True,parents=True)
 k=KC(a.kernel);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);words={};decoded={}
 for pc in range(ENTRY,B+0x80e8e20,4):
  raw=k.word(pc)[0];i=next(cs.disasm(raw,pc));words[pc]=raw;decoded[pc]=(i.mnemonic,i.op_str)
 if not(a.output/'experiment.json').exists():
  save(a.output/'experiment.json',dict(hypothesis='actual retained collapse Frame first needs a diagnostic counter; independent explicit diagnostic storage and lock-held body ABIs expose actual no-shadow/eligibility/retry/collapse/bypass writers',
   expected='strict exact ordered access/full retained RAM/defined pending arguments; no successful VM/lock/free helpers',old_inputs_replayed=0,
   native_CPU_defaults=0,foreign_RAM_imports=0,source='object_collapse.md hypothesis before execution'))
  save(a.output/'source.json',dict(kernel=str(a.kernel),function=k.function(ENTRY,'com.apple.kernel'),
   parent=str(a.parent/'page-overwrite-through-empty-with-pageability-target.json.gz'),
   public_source='XNU10063.141.1 vm_object.c:4359,4644,4764..5190',
   windows=[[hex(ENTRY),hex(B+0x80e8e20)]],words=[[pc,raw.hex(),*decoded[pc]]for pc,raw in words.items()],
   private_stack='800000..incoming abort SP800700; actual full Frame/stack retained in originals',
   PAC_return_ABI='existing explicit opaque PACIBSP/RETAB caller-return contract; no native CPU/PAC',old_prefix_replayed=0))
 if not(a.output/'inputs.json.gz').exists():compressed(a.output/'inputs.json.gz',cases(a.parent))
 inputs=load(a.output/'inputs.json.gz')
 if not any(c['name']=='explicit-no-shadow-return'for c in inputs):
  q=copy.deepcopy(inputs[1]);q['name']='explicit-no-shadow-return';put(q,OBJECT+0x48,8,0)
  q['new_inputs'].append('explicit NULL shadow alternative; retained native parent shadow is uninitialized CC material')
  inputs.append(q);compressed(a.output/'inputs.json.gz',inputs)
 if not any(c['name']=='explicit-packed-page-array-global-missing'for c in inputs):
  q=copy.deepcopy(next(c for c in inputs if c['name']=='packed-page-array-base-native-missing'))
  q['name']='explicit-packed-page-array-global-missing';q['registers'][22]=B+0x79d6000
  q['new_inputs'].append('explicit original-prologue X22 globals base, page-array pointer still absent')
  inputs.append(q);compressed(a.output/'inputs.json.gz',inputs)
 for c in inputs:
  path=a.output/(c['name']+'-target.json.gz')
  if not path.exists():
   raw=dict(c,blocks=[dict(address=r['address'],data=bytes.fromhex(r['data']))for r in c['blocks']])
   compressed(path,original(raw,words,decoded))
 if a.targets_only:
  print([(c['name'],load(a.output/(c['name']+'-target.json.gz'))['instructions'],hex(load(a.output/(c['name']+'-target.json.gz'))['stop']))for c in inputs]);return
 out=a.output/a.reference_name;out.mkdir(exist_ok=True);so=out/'reference.so'
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(Path(__file__).with_suffix('.c')).replace('_check.c','.c'),'-o',str(so)],capture_output=True,text=True)
 (out/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));lib.upl_object_collapse_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,Invoke,C.c_void_p,C.POINTER(Result)]
 rows=[]
 for c in inputs:
  suffix='-C-register-base-corrected.json.gz'if c['name']=='packed-page-array-base-native-missing'else'-C.json.gz'
  path=out/(c['name']+suffix)
  if not path.exists():compressed(path,reference(lib,c))
  got=load(path);t=load(a.output/(c['name']+'-target.json.gz'));r=got['result']
  def private(a):return STACK<=a<SP
  actual=[z for z in got['accesses']if not private(z[2])];expected=[z for z in t['accesses']if not private(z[2])]
  diff={}
  if actual!=expected:
   j=next((j for j,(x,y)in enumerate(zip(actual,expected))if x!=y),min(len(actual),len(expected)))
   diff=dict(index=j,C=actual[max(0,j-3):j+4],original=expected[max(0,j-3):j+4],C_count=len(actual),original_count=len(expected))
  gm,tm=memory(got['blocks']),memory(t['blocks']);ramdiff=[hex(z)for z in gm if not private(z)and gm[z]!=tm[z]]
  save(out/(c['name']+'-comparison.json'),dict(difference=diff,RAM_difference=ramdiff[:16],C_result=r,original_stop=hex(t['stop'])))
  assert not diff,(c['name'],diff)
  assert not ramdiff,(c['name'],'RAM',ramdiff[:16])
  assert r['stop']==t['stop'],(c['name'],'stop',r,hex(t['stop']))
  if r['returned']or r['reached_boundary']:assert got['status']==0 and t['status']==4
  else:assert got['status']==t['status']and got['strict']==t['strict'],(c['name'],'strict',got['strict'],t['strict'])
  if r['pending']['target']:
   call=r['pending'];raw=t['pending'][-1];assert(call['pc'],call['target'],call['return_pc'])==(raw['pc'],raw['target'],raw['return_pc'])
   for j in range(8):
    if call['defined_argument_mask']&(1<<j):assert call['arguments'][j]==t['frame']['x'][j],(c['name'],'pending argument',j)
  assert not t['Device']and not t['events']and not t['architecture_events']
  rows.append(dict(name=c['name'],status='PASS',original_words=t['instructions'],retired_words=t['instructions']-(t['status']in(1,2,3)),
   reads=sum(z[0]=='r'for z in actual),writes=sum(z[0]=='w'for z in actual),RAM_bytes=sum(not private(z)for z in gm),
   stop=hex(t['stop']),missing=hex(r['missing']),pending=hex(r['pending']['target']),returned=bool(r['returned']),reached_boundary=bool(r['reached_boundary'])))
 checks=dict(status='PASS_UPL_OBJECT_COLLAPSE',cases=len(rows),new_original_words=sum(r['original_words']for r in rows),
  new_retired_words=sum(r['retired_words']for r in rows),rows=rows,successful_callee_services=0,old_abort_prefix_replayed=0,native_CPU_defaults=0)
 save(a.output/'checks.json',checks);print(checks)
if __name__=='__main__':main()
