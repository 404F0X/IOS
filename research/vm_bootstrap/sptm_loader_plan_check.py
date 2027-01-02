"""New loader plans: actual pinned community source, then independent C."""
from __future__ import annotations
import argparse,ast,contextlib,ctypes as C,dataclasses,gc,hashlib,io,json,struct,subprocess,sys
from pathlib import Path
from types import SimpleNamespace
import sptm_loader_plan as lp

def save(path,value):path.write_text(json.dumps(value,indent=2)+'\n')
def load(path):return json.loads(path.read_text())

def source_bytes(descriptor,offset,width):
 """Read only this fresh sparse descriptor, without legacy backing imports."""
 data=bytearray(width);covered=0
 with open(descriptor['source'],'rb')as f:
  for e in descriptor.get('extents',[]):
   lo=max(offset,e['offset']);hi=min(offset+width,e['offset']+e['length'])
   if lo>=hi:continue
   f.seek(e['file_offset']+lo-e['offset']);part=f.read(hi-lo);assert len(part)==hi-lo
   data[lo-offset:hi-offset]=part;covered+=hi-lo
 if covered!=width:assert descriptor.get('gaps')=='zero-fill from MachO.prepare_image'
 return bytes(data)

def source_original(plan,out):
 """Execute the fixed original prepare_image and allocation source once.

 Allocation uses opaque source-length views after full original byte checks;
 it neither materializes a guest physical arena nor substitutes prior output.
 """
 sys.path.insert(0,str(lp.SOURCE_ROOT.parent))
 from m1n1.macho import MachO
 assert Path(sys.modules[MachO.__module__].__file__).resolve()==(lp.SOURCE_ROOT/'macho.py').resolve()
 hv=lp.SOURCE_ROOT/'hv/__init__.py';tree=ast.parse(hv.read_text());hc=next(n for n in tree.body if isinstance(n,ast.ClassDef)and n.name=='HV')
 method=next(n for n in hc.body if isinstance(n,ast.FunctionDef)and n.name=='load_macos_sptm')
 receipts={};samples=[];source_log=io.StringIO();maps={}
 class Blob:
  def __init__(self,name,length):self.name=name;self.length=length
  def __len__(self):return self.length
 def inspect_piece(name,raw,source_function):
  descriptor=plan['parts'][name];assert len(raw)==descriptor['length'],name
  h=hashlib.sha256()
  for off in range(0,len(raw),0x10000):
   a=memoryview(raw)[off:off+0x10000];b=source_bytes(descriptor,off,len(a));assert a==b,(name,hex(off));h.update(a)
  positions={0,max(0,len(raw)-64)}
  for e in descriptor.get('extents',[]):
   for edge in(e['offset'],e['offset']+e['length']):positions.add(max(0,min(max(0,len(raw)-64),edge-32)))
  if raw:
   for off in sorted(positions):samples.append(dict(name=name,offset=off,data=bytes(memoryview(raw)[off:off+64]).hex(),source_function=source_function))
  receipts[name]=dict(length=len(raw),sha256=h.hexdigest(),full_sparse_bytes_equal=True,source_function=source_function)
  return Blob(name,len(raw))
 with contextlib.redirect_stdout(source_log):
  for name,prefix in(('BootKC','xnu'),('SPTM','sptm'),('TXM','txm')):
   path=plan['images'][name]['path']
   with open(path,'rb')as f:
    macho=MachO(f);prepared,segments=macho.prepare_image()
    node=next(n for n in method.body if isinstance(n,ast.Assign)and any(isinstance(t,ast.Name)and t.id==prefix+'_map'for t in n.targets))
    ns={prefix+'_image':prepared,prefix+'_segments':segments};exec(compile(ast.Module(body=[node],type_ignores=[]),str(hv)+':original-slice','exec'),ns)
    actual=ns[prefix+'_map'];maps[name]={suffix:inspect_piece(name+'-'+suffix,raw,f'm1n1@{lp.PIN}:MachO.prepare_image + HV.load_macos_sptm:{node.lineno}')for suffix,raw in actual.items()}
    assert len(prepared)==plan['images'][name]['image_size']
   del ns,actual,prepared,segments,macho;gc.collect()
  bundle_class=next(n for n in tree.body if isinstance(n,ast.ClassDef)and n.name=='ExclaveBundleLoader')
  ns={'struct':struct};exec(compile(ast.Module(body=[bundle_class],type_ignores=[]),str(hv)+':original-bundle','exec'),ns)
  blob=Path(plan['bundle']['path']).read_bytes();actual=ns['ExclaveBundleLoader']().load_bundle(blob)
  maps['CL4']={suffix:inspect_piece('CL4-'+suffix,raw,f'm1n1@{lp.PIN}:ExclaveBundleLoader.load_bundle')for suffix,raw in actual.items()}
  del actual,blob;gc.collect()
  tc=plan['parts']['TrustCache'];tcraw=source_bytes(tc,0,tc['length']);receipts['TrustCache']=dict(length=len(tcraw),sha256=hashlib.sha256(tcraw).hexdigest(),source_function='explicit IM4P software byte provider for original runtime memcpy8')
  samples.append(dict(name='TrustCache',offset=0,data=tcraw[:64].hex(),source_function=receipts['TrustCache']['source_function']));del tcraw
  # Execute the original _prepare_load arithmetic prefix, before hardware
  # tracer/unmap operations. heap and RAM are explicit software inputs.
  prepare=next(n for n in hc.body if isinstance(n,ast.FunctionDef)and n.name=='_prepare_load')
  arithmetic=prepare.body[:6]
  heap=plan['allocation_abi']['heap_top'];end=plan['allocation_abi']['ram_end']
  ctx=SimpleNamespace(u=SimpleNamespace(heap_top=heap,ba=SimpleNamespace(mem_size_actual=end-(heap&~0xffffffff),devtree_size=plan['device_tree_input']['capacity'])),mem_top=end)
  exec(compile(ast.Module(body=arithmetic,type_ignores=[]),str(hv)+':original-prepare-arithmetic','exec'),dict(self=ctx))
  assert ctx.guest_base==plan['allocation_abi']['guest_base']
  class NeedRuntime(Exception):pass
  class LiveMap:
   def __getattr__(self,name):
    if name=='TrustCache':return Blob('TrustCache',plan['parts']['TrustCache']['length']),plan['parts']['TrustCache']['length']
    raise NeedRuntime(name)
  committed=[];writes=[]
  class OutputMap:
   def __setattr__(self,name,value):committed.append(dict(name=name,base=value[0],length=value[1]))
  live=LiveMap();output=OutputMap()
  ctx.u.adt={'chosen':{'memory-map':live}};ctx.adt={'chosen':{'memory-map':output}}
  ctx._load_executable_raw=lambda data,base,label:writes.append(dict(name=label,base=base,length=len(data),kind='complete original-prepared piece; length view after full bytes check'))
  ctx.p=SimpleNamespace(memcpy8=lambda base,start,length:writes.append(dict(name=start.name,base=base,length=length,kind='explicit software byte provider for original memcpy8')))
  first=next(i for i,n in enumerate(method.body)if isinstance(n,ast.ClassDef)and n.name=='MemoryMapEntry')
  stop=next(i for i,n in enumerate(method.body)if isinstance(n,ast.If)and ast.unparse(n.test).startswith('exclave_trustcache_path'))
  setup=method.body[first:stop]
  assign=next(i for i,n in enumerate(method.body)if isinstance(n,ast.Assign)and any(isinstance(t,ast.Name)and t.id=='image_size'for t in n.targets))
  ns=dict(self=ctx,dataclass=dataclasses.dataclass,xnu_map=maps['BootKC'],sptm_map=maps['SPTM'],txm_map=maps['TXM'],cl4_map=maps['CL4'],align=lp.data_functions()['align'],__name__=__name__)
  block=ast.Module(body=setup+method.body[assign:assign+2],type_ignores=[])
  frontier=None
  try:exec(compile(block,str(hv)+':original-order-and-allocation','exec'),ns)
  except NeedRuntime as e:frontier=e.args[0]
  assert frontier=='RTBuddySeg'
 (out/'source-original.log').write_text(source_log.getvalue())
 save(out/'source-original-samples.json',samples)
 result=dict(source_commit=lp.PIN,source_files=[str(lp.SOURCE_ROOT/'macho.py'),str(hv)],
  prepare_image_original_executions=3,original_bundle_executions=1,original_order_and_allocation_executions=1,
  heap_top=heap,physical_base=ctx.phys_base,guest_base=ctx.guest_base,parts=receipts,rows=committed,next_required_input=frontier,
  used=ns['image_size'],writes=writes,samples=len(samples),sample_schema=['name','offset','data','source_function'],
  source_allocation_data='opaque original piece length views after complete original byte comparison; no physical RAM materialization',
  old_experiments_reexecuted=0,native_boot_admission=False)
 save(out/'source-original.json',result);return result

def independent_c(plans,source,out):
 co=out/'C';co.mkdir(exist_ok=True);so=co/'loader_layout.so';csrc=lp.HERE.parent/'sptm_startup_memory/loader_layout.c'
 if not so.exists():
  build=subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',str(csrc),'-o',str(so)],capture_output=True,text=True);(co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));U=C.c_uint64
 lib.loader_macho_lengths.argtypes=[C.c_char_p,C.c_uint,C.POINTER(U),C.POINTER(U)]
 large=plans['large-prefix'];f=lp.data_functions()
 for kind,name in enumerate(('BootKC','SPTM','TXM')):
  lengths=(U*6)();image_size=U();assert lib.loader_macho_lengths(large['images'][name]['path'].encode(),kind,lengths,C.byref(image_size))==0
  assert image_size.value==large['images'][name]['image_size']
  for i,suffix in enumerate(('ro','rs','rx','bx','rw','le')):
   key=name+'-'+suffix
   if key in source['parts']:assert lengths[i]==source['parts'][key]['length']
 offsets=(U*2)();sizes=(U*2)();lib.loader_bundle_lengths.argtypes=[C.c_char_p,C.POINTER(U),C.POINTER(U)]
 assert lib.loader_bundle_lengths(large['bundle']['path'].encode(),offsets,sizes)==0
 for i,name in enumerate(('CL4-rx','CL4-rw')):assert sizes[i]==source['parts'][name]['length']and offsets[i]==large['parts'][name]['extents'][0]['file_offset']
 known=source['rows'];lengths=(U*len(known))(*(r['length']for r in known));lib.loader_assign.argtypes=[U,U,C.c_uint,C.POINTER(U),C.POINTER(U),C.POINTER(U)]
 checks=[]
 for name,plan in plans.items():
  abi=plan['allocation_abi'];errors=[]
  if name=='missing-heap':assert plan['next_required_input']=='heap_top'and not plan['rows']
  elif name=='missing-RAM':assert plan['next_required_input']=='ram_end'and not plan['rows']
  else:
   sentinel=0xcccccccccccccccc;bases=(U*len(known))(*([sentinel]*len(known)));used=U(0xdeadbeef)
   rc=lib.loader_assign(abi['guest_base'],abi['capacity'],len(known),lengths,bases,C.byref(used))
   count=len(plan['rows']);assert list(bases)[:count]==[r['base']for r in plan['rows']]
   for row,original in zip(plan['rows'],known):assert(row['name'],row['length'])==(original['name'],original['length'])
   if name=='small-4MiB-payload':
    assert rc==-1 and plan['next_required_input']=='BootKC-rx'and count==4
    assert list(bases)[count:]==[sentinel]*(len(known)-count)and used.value==0xdeadbeef
   else:
    assert rc==0 and used.value==plan['used']==source['used']and plan['next_required_input']=='RTBuddySeg'
    assert[(r['name'],r['base'],r['length'])for r in plan['rows']]==[(r['name'],r['base'],r['length'])for r in known]
  assert not plan['native_boot_admission']and not plan['published_late_fields']
  assert set(plan['memory_map'])=={r['name']for r in plan['rows']}
  assert not any(n in plan['memory_map']for n in('slide','TXM_entry','BootKC_entry','SPTM-rm','CL4_entry'))
  checks.append(dict(name=name,status='PASS',rows=len(plan['rows']),used=plan['used'],frontier=plan['frontier'],late_fields_published=False))
 result=dict(status='PASS_SOURCE_DRIVEN_LOADER_PLAN',cases=checks,source_original_saved_before_C=True,
  source_original_prepares=source['prepare_image_original_executions'],source_original_bundle=source['original_bundle_executions'],
  source_full_image_parts=len(source['parts']),source_samples=source['samples'],C_macho_parsers=3,C_bundle_parser=1,
  full_source_bytes_equal=True,old_experiments_reexecuted=0,whole_RAM_materialized=False,native_boot_admission=False)
 save(co/'checks.json',result);save(out/'checks.json',result);return result

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=lp.RESULT_ROOT/'sptm-loader-plan');p.add_argument('--source-only',action='store_true');a=p.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=True)
 experiment=out/'experiment.json'
 if not experiment.exists():save(experiment,dict(hypothesis='one heap/RAM input and fixed original source order produce complete source-backed image slices and exact prefix PA assignments',expected='missing heap/RAM retain dependencies;4MiB payload stops before complete BootKC-rx;256MiB total RAM reaches RTBuddySeg; all bytes equal original prepare_image',reject='hand-picked3RO addresses, partial over-capacity row, unavailable late fields, reserved DT bytes treated as loaded, or original-byte mismatch'))
 heap=0x3000000000
 specifications={'missing-heap':{},'missing-RAM':dict(heap_top=heap),'small-4MiB-payload':dict(heap_top=heap,ram_end=heap+lp.GAP+0x400000),'large-prefix':dict(heap_top=heap,ram_end=heap+0x10000000)}
 plans={}
 for name,kw in specifications.items():
  plan=lp.plan_loader(**kw);save(out/(name+'.json'),plan);plans[name]=plan
 source_path=out/'source-original.json'
 source=load(source_path)if source_path.exists()else source_original(plans['large-prefix'],out)
 if a.source_only:print(dict(status='SOURCE_ORIGINAL_SAVED',rows=len(source['rows']),used=hex(source['used']),samples=source['samples'],frontier=source['next_required_input']));return
 result=independent_c(plans,source,out);print(dict(status=result['status'],cases=len(result['cases']),parts=result['source_full_image_parts'],samples=result['source_samples']))
if __name__=='__main__':main()
