"""Only new postallocator abort-context inputs; retain real caller save area."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ane_ap_notify'))
from driver_shared_resource import B,KC,original
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from mmu_runtime_callbacks_check import load,save
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed
from mmu_runtime_device_chain_check import plain
from mmu_runtime_environment_check import Call,Invoke
ENTRY=B+0x80ffe00;CTX=B+0x15810000;THREAD=B+0x15800000;TABLE=B+0x15820000;SUB=B+0x15830000
BOUNDARIES=[B+p for p in(0x810054c,0x81005d4,0x8100608,0x80fffa8)]
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in 'value stop missing width reads writes actions upl vector thread work context limit offset size sp'.split()]+[
  ('registers',U*31),('valid_register_mask',U),('status',C.c_uint),('reached_boundary',C.c_uint)]
def memory(blocks):return{p['address']+j:v for p in blocks for j,v in enumerate(bytes.fromhex(p['data']))}
def put(c,a,n,v):
 p=next(p for p in c['blocks']if p['address']<=a and a+n<=p['address']+len(bytes.fromhex(p['data'])))
 d=bytearray.fromhex(p['data']);offset=a-p['address'];d[offset:offset+n]=(v&((1<<(n*8))-1)).to_bytes(n,'little');p['data']=d.hex()
def add(c,a,n,fill=0xcc):c['blocks'].append(dict(address=a,data=(bytes([fill])*n).hex()))
def cases(parent):
 t=load(parent/'linked-ordinary-real-work-call-target.json.gz');f=t['frame'];assert f['pc']==B+0x80275fc
 rows=[];upl=f['x'][25]
 base=dict(entry=ENTRY,registers=list(f['x']),sp=f['sp'],initial_nzcv=f['nzcv']<<28,initial_q=f['q'],
  blocks=copy.deepcopy(t['blocks']),boundaries=BOUNDARIES,profile=1,unicorn_cpu_model=3,
  provenance=['actual retained abort prologue stack/Frame, pending allocator not executed',
   'explicit postallocator function ABI X0=context orNULL; no allocation-result service',
   'Unicorn MAX3 enables LSE, no native CPU observation'],architecture={})
 def fresh(name,ctx=True):
  c=copy.deepcopy(base);c['name']=name;c['registers'][0]=CTX if ctx else 0
  if ctx:add(c,CTX,0x208)
  rows.append(c);return c
 fresh('postallocator-context-native-TPIDR-missing')
 fresh('postallocator-null-native-fallback-counter-missing',False)
 c=fresh('postallocator-null-software-counter-native-TPIDR-missing',False);add(c,B+0xab5daf4,4,0)
 def software(name,ctx=True,flags=0):
  c=fresh(name,ctx);c['architecture']={'tpidr_el1':THREAD};add(c,THREAD,0x4a8)
  put(c,THREAD+0x4a0,4,0x12345678)
  c['provenance']+=['explicit finite software TPIDR/current-thread token 12345678',
   'explicit raw UPL metadata and unlocked CASA word; serialized singlePE profile1']
  for a,n,v in [(upl+8,8,0),(upl+0x18,4,flags),(upl+0x20,8,0),(upl+0x28,4,0x10000),(upl+0x38,8,B+0x15730000),(upl+0x40,8,0)]:put(c,a,n,v)
  if not ctx:add(c,B+0xab5daf4,4,0)
  return c
 c=software('ordinary-context-thread-to-object-lock');c['registers'][19]=64
 c=software('ordinary-context-limit-seven');c['registers'][19]=7
 c=software('ordinary-null-context-to-object-lock',False)
 c=software('ordinary-context-missing-thread-token');c['blocks']=[p for p in c['blocks']if p['address']!=THREAD]
 c=software('ordinary-context-missing-UPL-lock-word')
 p=next(p for p in c['blocks']if p['address']==upl);c['blocks'].remove(p);d=bytes.fromhex(p['data'])
 c['blocks']+=[dict(address=upl,data=d[:8].hex()),dict(address=upl+16,data=d[16:].hex())]
 c=software('contended-UPL-real-acquire-pending');put(c,upl+8,8,0xdeadbeef01234567)
 for ctx in (False,True):
  c=software(('context'if ctx else'null-context')+'-range-error',ctx);put(c,upl+0x28,4,0x4000)
  c['registers'][20]=0x4000;c['registers'][26]=0x4000
 c=software('device-memory-skips-range-check',flags=0x40);put(c,upl+0x28,4,0);c['registers'][26]=0x7fffffff
 software('kernel-object-real-shared-object-lock',flags=0x2000)
 software('shadowed-object-first-real-object-lock',flags=0x1000)
 software('vector-flag-null-table-falls-back-ordinary',flags=0x4000)
 def vector(name,ctx=True,entries=None):
  c=software(name,ctx,flags=0x4000);put(c,upl+0x40,8,TABLE);add(c,TABLE,0x70)
  if entries is None:entries=[(SUB,0,0x10000)]
  put(c,TABLE+4,4,len(entries));add(c,SUB,0x90)
  for i,(sub,off,length)in enumerate(entries):
   for a,n,v in[(TABLE+0x30+16*i,8,sub),(TABLE+0x38+16*i,4,off),(TABLE+0x3c+16*i,4,length)]:put(c,a,n,v)
  for a,n,v in[(SUB+0x18,4,0),(SUB+0x20,8,0),(SUB+0x28,4,0x10000),(SUB+0x38,8,B+0x15730000)]:put(c,a,n,v)
  return c
 for ctx in(False,True):
  c=vector(('context'if ctx else'null-context')+'-vector-zero-size',ctx);c['registers'][26]=0
 vector('vector-empty-records-cleanup',False,[])
 vector('vector-null-selected-subUPL-cleanup',False,[(0,0,0x10000)])
 c=vector('vector-no-covering-record-cleanup',False,[(SUB,0,0x4000)]);c['registers'][20]=0x8000
 c=vector('vector-selects-second-record',True,[(SUB,0,0x4000),(SUB,0x4000,0x8000)]);c['registers'][20]=0x5000;c['registers'][26]=0x1000
 c=vector('vector-partial-transfer-preserves-remainder',True,[(SUB,0,0x8000)]);c['registers'][20]=0x4000;c['registers'][26]=0x8000
 c=vector('vector-first-record-start-underflow-clamps',True,[(SUB,0x4000,0x4000)]);c['registers'][20]=0;c['registers'][26]=0x4000
 c=vector('vector-later-record-underflow-real-panic',True,[(SUB,0,0x1000),(SUB,0x8000,0x4000)]);c['registers'][20]=0x4000;c['registers'][26]=0x1000
 c=vector('vector-selected-subUPL-metadata-missing');c['blocks']=[p for p in c['blocks']if p['address']!=SUB]
 return rows
def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];strict=[];events=[];calls=[];errors=[]
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  d=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(d,'little');accesses.append(['r',pc,a,n,d.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  d=v.to_bytes(n,'little');cells.update(enumerate(d,a));accesses.append(['w',pc,a,n,d.hex()]);return 1
 @Action
 def action(_,kind,pc,word,out):
  if kind!=8 or(pc,word)not in[(B+0x80ffe14,0xd538d088),(B+0x80ffe74,0xd538d093)]:errors.append([kind,pc,word]);return 0
  if'tpidr_el1'not in c['architecture']:strict.append([3,pc,word,0]);return 0
  out[0]=c['architecture']['tpidr_el1'];events.append(dict(kind=kind,pc=pc,operand=word,value=out[0]));return 1
 @Invoke
 def invoke(_,ptr,out):
  q=ptr.contents;calls.append(plain(q));r=out.contents;r.status=4;r.stop=q.target;r.missing=q.target;r.returned=0
  strict.append([4,q.target,q.target,0]);return 0
 bus=Bus(None,read,read,write,action);r=Result()
 status=lib.upl_abort_context_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['sp'],c['profile'],invoke,None,C.byref(r))
 return dict(status=status,result=plain(r),accesses=accesses,strict=strict,architecture_events=events,calls=calls,errors=errors,
  blocks=[dict(address=p['address'],data=bytes(cells[p['address']+j]for j in range(len(bytes.fromhex(p['data'])))).hex())for p in c['blocks']])
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--parent',type=Path,default=Path('../../upl-abort-range'))
 p.add_argument('--output',type=Path,default=Path('../../upl-abort-context'));p.add_argument('--targets-only',action='store_true')
 p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 p.add_argument('--reference-name',default='C');a=p.parse_args();a.output.mkdir(exist_ok=True,parents=True)
 windows=[(0x80ffe00,0x80fffa8),(0x80fffe8,0x80fffec),(0x810065c,0x810066c),(0x810068c,0x81006a8)]
 k=KC(a.kernel);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);words={};decoded={}
 for lo,hi in windows:
  for pc in range(B+lo,B+hi,4):
   raw=k.word(pc)[0];words[pc]=raw;i=next(cs.disasm(raw,pc));decoded[pc]=(i.mnemonic,i.op_str)
 if not(a.output/'experiment.json').exists():
  save(a.output/'experiment.json',dict(hypothesis='real post-zalloc thread/context/UPL lock prelude produces cleanup stack itself; explicit null-context path uses stack work and genuine fallback count',
   expected='complete RAM including producer stack, ordered access, action8 and logical nonvolatile ABI agree with original',
   old_abort_prefix_replayed=0,successful_allocator_or_lock_services=0,foreign_RAM=0,origin='abort_context.md before target execution'))
  save(a.output/'source.json',dict(kernel=str(a.kernel),parent=str(a.parent/'linked-ordinary-real-work-call-target.json.gz'),
   parent_status='explicit caller ABI actual prologue/stack, allocator still pending80275FC',function=k.function(ENTRY,'com.apple.kernel'),
   windows=windows,words=[[pc,raw.hex(),*decoded[pc]]for pc,raw in words.items()],
   early_cleanup=[hex(z)for z in BOUNDARIES],public_source='XNU10063.141.1 vm_pageout.c:5691,8330..8445,10486,10587..10625',
   architecture_profile='software TPIDR only when explicit; CASA serial-singlePE1 and Unicorn MAX3, not native CPU',old_prefix_replayed=0))
 if not(a.output/'inputs.json.gz').exists():compressed(a.output/'inputs.json.gz',cases(a.parent))
 inputs=load(a.output/'inputs.json.gz')
 for c in inputs:
  path=a.output/(c['name']+'-target.json.gz')
  if not path.exists():
   raw=dict(c,blocks=[dict(address=p['address'],data=bytes.fromhex(p['data']))for p in c['blocks']]);compressed(path,original(raw,words,decoded))
 if a.targets_only:
  print([(c['name'],load(a.output/(c['name']+'-target.json.gz'))['instructions'],hex(load(a.output/(c['name']+'-target.json.gz'))['stop']))for c in inputs]);return
 out=a.output/a.reference_name;out.mkdir(exist_ok=True);so=out/'reference.so'
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(Path(__file__).with_name('abort_context.c')),'-o',str(so)],capture_output=True,text=True)
 (out/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));lib.upl_abort_context_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 rows=[]
 for c in inputs:
  suffix={'contended-UPL-real-acquire-pending':'-C-CASA-beat-corrected.json.gz',
   'vector-later-record-underflow-real-panic':'-C-panic-stack-corrected.json.gz'}.get(c['name'],'-C.json.gz')
  path=out/(c['name']+suffix)
  if not path.exists():compressed(path,reference(lib,c))
  g=load(path);t=load(a.output/(c['name']+'-target.json.gz'));r=g['result'];diff={}
  if g['accesses']!=t['accesses']:
   j=next((j for j,(x,y)in enumerate(zip(g['accesses'],t['accesses']))if x!=y),min(len(g['accesses']),len(t['accesses'])))
   diff=dict(index=j,C=g['accesses'][max(0,j-2):j+4],original=t['accesses'][max(0,j-2):j+4],C_count=len(g['accesses']),original_count=len(t['accesses']))
  gm,tm=memory(g['blocks']),memory(t['blocks']);ramdiff=[hex(a)for a in gm if gm[a]!=tm[a]]
  regdiff=[(i,hex(r['registers'][i]),hex(t['frame']['x'][i]))for i in range(31)if r['valid_register_mask']&(1<<i)and r['registers'][i]!=t['frame']['x'][i]]
  save(out/(c['name']+'-comparison.json'),dict(access_difference=diff,RAM_difference=ramdiff[:16],register_difference=regdiff,C_result=r,original_stop=hex(t['stop'])))
  assert not g['errors'],g['errors'];assert not diff,(c['name'],diff);assert not ramdiff,(c['name'],'RAM',ramdiff[:16]);assert not regdiff,(c['name'],'registers',regdiff)
  assert g['architecture_events']==t['architecture_events'],(c['name'],'architecture')
  assert r['stop']==t['stop'],(c['name'],'stop',hex(r['stop']),hex(t['stop']))
  if r['reached_boundary']:assert g['status']==0 and t['status']==4
  else:assert(g['status'],g['strict'])==(t['status'],t['strict']),(c['name'],'strict',g['strict'],t['strict'])
  if r['pending']['target']:
   p=r['pending'];q=t['pending'][-1];assert(p['pc'],p['target'],p['return_pc'])==(q['pc'],q['target'],q['return_pc'])
  assert not t['events']and not t['Device']
  rows.append(dict(name=c['name'],status='PASS',original_words=t['instructions'],retired_words=t['instructions']-(t['status']in(1,2,3)),
   reads=r['reads'],writes=r['writes'],actions=r['actions'],RAM_bytes=len(gm),stop=hex(r['stop']),missing=hex(r['missing']),
   upl=hex(r['upl']),vector=hex(r['vector']),thread=hex(r['thread']),work=hex(r['work']),context=hex(r['context']),limit=r['limit'],
   offset=hex(r['offset']),size=hex(r['size']),pending=hex(r['pending']['target']),reached_boundary=bool(r['reached_boundary'])))
 checks=dict(status='PASS_UPL_ABORT_CONTEXT_PRODUCER',cases=len(rows),new_original_words=sum(r['original_words']for r in rows),
  new_retired_words=sum(r['retired_words']for r in rows),rows=rows,whole_RAM_including_stack=True,successful_allocator_or_lock_services=0,
  old_abort_prefix_replayed=0,native_TPIDR_supplied=False)
 save(a.output/'checks.json',checks);print(checks)
if __name__=='__main__':main()
