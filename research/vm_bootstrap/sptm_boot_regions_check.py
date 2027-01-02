"""SPTM88618 merge plus explicit reused-qsort semantic boundary, fresh inputs."""
from __future__ import annotations
import argparse,ctypes as C,inspect,struct,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[1]
sys.path.insert(0,str(ROOT));sys.path.insert(0,str(HERE.parent/'vm_upl_lifetime'))
import sptm_io_sort_check as sort
import sptm_boot_allocate_check as alloc
from research.sptm_startup_memory.boot_layout_words import WORDS as REGION_WORDS
from research.sptm_startup_memory.sort_words import WORDS as SORT_WORDS
from vnode_reference_check import U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory
from pmap_boot_data_check import admit
B=sort.B;ENTRY=B+0x88618;RETURN=0x110000;ARRAY=B+0xa5a60;COUNT=B+0xa5a58;INPUT=B+0xa5410;DESC=B+0xa5418
STACK=0xe500000;SP=STACK+0x1ff00;GUARD=B+0xfb40
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in'value stop missing width reads writes actions rows comparisons'.split()]+[('status',C.c_uint),('returned',C.c_uint),('semantic_sort',C.c_uint)]

def bind(k=None):
 im=alloc.image.files(k)['sptm'];w={};d={};cs=sort.Cs(sort.CS_ARCH_ARM64,sort.CS_MODE_ARM);receipts=[]
 expected={o:v for o,v in SORT_WORDS.items()if o<0x70000};expected.update({o:v for o,v in REGION_WORDS.items()if 0x88618<=o<0x88770})
 for offset,(word,_)in sorted(expected.items()):
  raw,proof=im.read(B+offset,4);assert raw==word.to_bytes(4,'little'),hex(offset)
  i=next(cs.disasm(raw,B+offset));w[B+offset]=raw;d[B+offset]=(i.mnemonic,i.op_str)
  if not receipts or receipts[-1]['file_offset']+receipts[-1]['bytes']!=proof['file_offset']:receipts.append(dict(proof,bytes=4))
  else:receipts[-1]['bytes']+=4
 return w,d,dict(build='21G101 T8132 SPTM, independent from AP21G93',image=str(im.path),ranges=receipts,words=[[pc,raw.hex(),*d[pc]]for pc,raw in sorted(w.items())],
  qsort_source=dict(repository='apple-oss-distributions/Libc',commit=sort.PIN,path='stdlib/FreeBSD/qsort.c'),semantic_sort=True,old_IO_scopes_reexecuted=0)

def declare_inputs(k,c):
 """Only missing original canary storage; existing runtime bytes are retained."""
 c.setdefault('blocks',[]);raw,proof=alloc.image.files(k)['sptm'].read(GUARD,8);admit(c,GUARD,raw,raw=True)
 c.setdefault('region_input_sources',[]).append(dict(address=GUARD,bytes=8,source=proof,role='original canary initial cell; existing caller value retained'))
 return c

def abi(c,*,sp=None,return_pc=RETURN,frame=None):
 if frame is not None:return dict(entry=ENTRY,registers=frame['x'],sp=frame['sp'],initial_q=frame.get('q',bytes(512).hex()),initial_nzcv=frame['nzcv']<<28,return_pc=return_pc)
 return dict(entry=ENTRY,registers=[0]*30+[return_pc],sp=c.get('sp',SP)if sp is None else sp,initial_q=bytes(512).hex(),initial_nzcv=0x20000000,return_pc=return_pc)

def fixture(k=None,*,rows=None):
 if rows is None:rows=[(0x3000000000,0xfffffff030000000,2)]
 c=dict(name='single',blocks=[],private_ranges=[[STACK,SP]],software_profile=7,unicorn_cpu_model=3,software_canary=0x13579bdf2468ace0,
  native_boot_admission=False,old_LAB_state_imported=False,successful_callee_services=0,
  software_ABI='fresh40B input descriptors, A5 output slots with distinct padding tags, explicit stack/canary and inactive PA; no final rows/checkpoints')
 c.update(abi(c));n=max(1,len(rows));out=bytearray(b'\xa5'*(24*n+16))
 for i in range(n):struct.pack_into('<I',out,24*i+20,0xb000+i)
 desc=b''.join(struct.pack('<QQQQIB3x',0xd000+i,i,p,v,pages,0)for i,(p,v,pages)in enumerate(rows))
 for a,data in[(INPUT,struct.pack('<I',len(rows))),(DESC,desc),(COUNT,b'\xcc'*4),(ARRAY,bytes(out)),(STACK,b'\xcc'*0x20000),(GUARD,struct.pack('<Q',c['software_canary']))]:
  if data:admit(c,a,data)
 declare_inputs(k,c);c['rows']=bytes(out).hex();c['count']=len(rows);return c

def cases(k=None):
 p=0x3000000000;v=0xfffffff030000000;mask=(1<<64)-1;rows=[]
 def add(name,r):c=fixture(k,rows=r);c['name']=name;rows.append(c);return c
 add('single',[(p,v,3)])
 add('adjacent-merge-after-zero-skip',[(p,v,2),(p+0x8000,v+0x8000,3),(1,2,0),(p+0x14000,v+0x14000,1)])
 add('VA-adjacent-PA-not-adjacent',[(p,v,2),(p+0x100000,v+0x8000,5)])
 add('PA-adjacent-VA-not-adjacent',[(p,v,2),(p+0x8000,v+0x100000,5)])
 add('first-zero-is-retained-later-zero-skips',[(p,v,0),(1,2,0)])
 add('u32-merged-page-overflow',[(p,v,0xffffffff),((p+(0xffffffff<<14))&mask,(v+(0xffffffff<<14))&mask,2),(p+0x4000,v+0x4000,4)])
 add('eight-equal-pages-distinct-rows',[(p+i*0x100000,v+i*0x100000,3)for i in range(8)])
 add('ten-mixed-pages',[(p+i*0x100000,v+i*0x100000,n)for i,n in enumerate([2,6,1,7,3,5,2,8,1,4])])
 add('count-zero-real-panic',[])
 c=add('missing-input-count',[(p,v,2)]);alloc.remove(c,INPUT,4)
 c=add('missing-second-descriptor-VA',[(p,v,2),(p+0x100000,v+0x100000,3)]);alloc.remove(c,DESC+40+24,8)
 c=add('missing-second-output-pages',[(p,v,2),(p+0x100000,v+0x100000,3)]);alloc.remove(c,ARRAY+24+16,4)
 return rows

def original(c,w,d):
 # Reuse actual-instruction PACIA/BLRAA oracle, adapting the input ABI and
 # observation addresses. No instruction or result is supplied by the host.
 text=inspect.getsource(sort.original)
 old="rows=bytes.fromhex(c['rows']);cells=dict(enumerate(rows,ARRAY));cells.update(enumerate(b'\\xcc'*0x20000,STACK));cells.update(enumerate(struct.pack('<Q',c['software_canary']),GUARD))"
 assert old in text;text=text.replace(old,"rows=bytes.fromhex(c['rows']);cells=memory(c['blocks'])")
 old="for a,data in [(ARRAY,rows),(STACK,b'\\xcc'*0x20000),(GUARD,struct.pack('<Q',c['software_canary']))]:u.mem_write(a,data)"
 assert old in text;text=text.replace(old,"for block in c['blocks']:u.mem_write(block['address'],bytes.fromhex(block['data']))")
 text=text.replace("u.reg_write(ar.UC_ARM64_REG_SP,SP);", "\n for j,value in enumerate(c['registers']):u.reg_write(getattr(ar,'UC_ARM64_REG_X'+str(j)),value)\n u.reg_write(ar.UC_ARM64_REG_SP,c['sp']);")
 text=text.replace('if pc==B+0x86660:', 'if pc==B+0x88750:').replace('if pc in(B+0x86688,B+0x86690):','if pc==B+0x8876c:')
 text=text.replace("rows=bytes(cells[ARRAY+j]for j in range(len(rows))).hex()",'rows=None')
 text=text.replace('target_saved_before_C=True)',"target_saved_before_C=True,blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])")
 ns=dict(vars(sort));ns.update(B=B,ENTRY=ENTRY,RETURN=c['return_pc'],ARRAY=ARRAY,STACK=STACK,SP=c['sp'],GUARD=GUARD,memory=memory)
 exec(compile(text,__file__+':reused-actual-qsort-oracle','exec'),ns);t=ns['original'](c,w,d)
 if any(q['kind']=='unicorn'for q in t['strict']):
  failure=HERE.parents[3]/'sptm-boot-regions'/(c['name']+'-unparsed-failure.json.gz');compressed(failure,t)
 return normalize(c,t,w,d)

def normalize(c,t,w,d):
 t['raw_oracle_strict']=t['strict'];strict=[];pending=[]
 for q in t['strict']:
  if q['kind']=='unicorn' and q['pc']not in w:
   assert d[t['trace'][-1]][0]=='bl'and q['error']=='Invalid memory fetch (UC_ERR_FETCH_UNMAPPED)'
   strict.append([4,q['pc'],q['pc'],0]);pending.append(dict(pc=t['trace'][-1],target=q['pc'],return_pc=t['frame']['x'][30],arguments=t['frame']['x'][:8]))
  elif q['kind']=='unknown_code':
   strict.append([4,q['pc'],q['pc'],0]);pending.append(dict(pc=t['trace'][-1],target=q['pc'],return_pc=t['frame']['x'][30],arguments=t['frame']['x'][:8]))
  else:strict.append([1 if q['kind']=='missing_read'else 2,q['pc'],q['address'],q['width']])
 t.update(status=strict[0][0]if strict else 0,strict=strict,pending=pending,stop=t['frame']['pc'])
 return t

def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];strict=[];calls=[]
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  raw=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(raw,'little');accesses.append(['r',pc,a,n,raw.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  raw=(v&((1<<(8*n))-1)).to_bytes(n,'little');cells.update(enumerate(raw,a));accesses.append(['w',pc,a,n,raw.hex()]);return 1
 @Action
 def action(_,kind,pc,operand,out):strict.append([3,pc,operand,0]);return 0
 @Invoke
 def invoke(_,p,out):calls.append(vr_serial(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target;return 0
 bus=Bus(None,read,read,write,action);r=Result();lib.vm_sptm_boot_regions_reference(C.byref(bus),ENTRY,(U*31)(*c['registers']),c['sp'],c['return_pc'],7,invoke,None,C.byref(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,result=vr_serial(r),accesses=accesses,strict=strict,calls=calls,blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def vr_serial(r):return alloc.vr.pl.serial(r)

def compare(c,t,g,path):
 escaped=[[t['frame']['sp'],t['frame']['sp']+8]]if t['pending']else[]
 private=lambda a:any(lo<=a<hi for lo,hi in c['private_ranges'])and not any(lo<=a<hi for lo,hi in escaped)
 semantic=lambda pc:pc==0 or B+0x6d014<=pc<B+0x6dc28 or B+0x88750<=pc<B+0x88770
 def beats(rows):return[[m,pc,a+j,min(8,n-j),raw[j*2:(j+min(8,n-j))*2]]for m,pc,a,n,raw in rows if not private(a)and not semantic(pc)for j in range(0,n,8)]
 ta,ga=beats(t['accesses']),beats(g['accesses']);r=g['result'];errors=[];diff={}
 if ta!=ga:
  j=next((j for j,(a,b)in enumerate(zip(ta,ga))if a!=b),min(len(ta),len(ga)));diff=dict(index=j,original=ta[max(0,j-2):j+7],C=ga[max(0,j-2):j+7],counts=[len(ta),len(ga)]);errors.append('merge ordered accesses')
 tm,gm=memory(t['blocks']),memory(g['blocks']);ram=[hex(a)for a in tm if not private(a)and tm[a]!=gm[a]]
 if ram:errors.append('complete public RAM')
 if(t['status'],t['stop'],t['strict'])!=(g['status'],r['stop'],g['strict']):errors.append('strict')
 if r['comparisons']!=len(t['comparisons']):errors.append('comparator count')
 if t['pending']:
  p,q=r['pending'],t['pending'][-1]
  if(p['pc'],p['target'],p['return_pc'])!=(q['pc'],q['target'],q['return_pc']):errors.append('pending')
  if any(p['arguments'][j]!=q['arguments'][j]for j in range(8)if p['defined_argument_mask']&(1<<j)):errors.append('pending args')
 elif r['pending']['target']:errors.append('unexpected pending')
 if not t['status']and(not r['returned']or not r['semantic_sort']):errors.append('semantic return')
 outcount=int.from_bytes(bytes(tm.get(COUNT+j,0)for j in range(4)),'little')if B+0x88678 in t['trace']else None
 ordered=[hex(int.from_bytes(bytes(tm[ARRAY+24*i+j]for j in range(8)),'little'))for i in range(min(outcount or 0,c['count']))]
 save(path,dict(errors=errors,accesses=diff,RAM=ram[:24],strict=[t['strict'],g['strict']],C_result=r,escaped_stack=escaped,semantic_sort_PCs_excluded=True,void_register_return_not_compared=True))
 return dict(name=c['name'],status='FAIL'if errors else'PASS',errors=errors,original_words=t['instructions'],merge_public_accesses=len(ta),comparisons=len(t['comparisons']),published_rows=outcount,physical_row_order=ordered,strict=t['strict'],result=r)

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--firmware',type=Path,default=Path('../recovered-artifacts/firmware'));p.add_argument('--output',type=Path,default=Path('../../sptm-boot-regions'));p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='actual88618 merge plus AppleLibc target variant with88750 descending u32 comparator reproduces full rows including unstable ties',expected='exact merge public accesses/RAM/pending and full sorted order/comparison count on fresh raw descriptors',reject='any byte/access/count mismatch, native-result input, or whole-qsort CPU claim',semantic_sort=True,old_IO_scopes_reexecuted=0))
 w,d,src=bind(a.firmware)
 if not(out/'source.json').exists():save(out/'source.json',src)
 ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,cases(a.firmware))
 inputs=load(ip);targets=[]
 for c in inputs:
  tp=out/(c['name']+'-target.json.gz')
  raw_failure=out/(c['name']+'-unparsed-failure.json.gz')
  if not tp.exists():compressed(tp,normalize(c,load(raw_failure),w,d)if raw_failure.exists()else original(c,w,d))
  targets.append(load(tp))
 if a.targets_only:print([dict(name=c['name'],words=t['instructions'],strict=t['strict'],comparisons=len(t['comparisons']))for c,t in zip(inputs,targets)]);return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so'
 for n in('sptm_boot_regions.c','sptm_io_sort.c'):
  q=co/n
  if not q.exists():q.write_bytes((HERE/n).read_bytes())
  assert q.read_bytes()==(HERE/n).read_bytes(),'changed C requires new --reference-name'
 if not so.exists():
  build=subprocess.run(['gcc','-std=c11','-O2','-fno-strict-aliasing','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'sptm_boot_regions.c'),str(HERE/'sptm_io_sort.c'),'-o',str(so)],capture_output=True,text=True);(co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_sptm_boot_regions_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 rows=[]
 for c,t in zip(inputs,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c))
  rows.append(compare(c,t,load(cp),co/(c['name']+'-difference.json')))
 failures=[r['name']for r in rows if r['errors']];result=dict(status='FAIL'if failures else'PASS_SPTM_BOOT_REGIONS',cases=len(rows),original_words=sum(t['instructions']for t in targets),rows=rows,failures=failures,semantic_sort=True,old_IO_scopes_reexecuted=0)
 save(co/'checks.json',result)
 if not failures:save(out/'checks.json',result)
 print(dict(status=result['status'],cases=len(rows),original_words=result['original_words'],failures=failures));assert not failures,failures
if __name__=='__main__':main()
