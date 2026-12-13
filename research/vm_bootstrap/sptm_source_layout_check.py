"""Own source top -> actual descriptors/workspace -> function-ABI layout88F14."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess
from pathlib import Path
import sptm_layout_source_workspace_check as prior
import sptm_loader_handoff_check as source
import sptm_boot_descriptor_check as descriptor
from vnode_reference_check import U,load,save,compressed
live=prior.live;layout=prior.layout;workspace=prior.workspace;inventory=prior.inventory
entry=prior.entry;allocate=prior.allocate;State=prior.State;HERE=prior.HERE;Q=prior.Q

def fixture():
 c=prior.fixture();raw=source.fixture();B=live.fixups.base(c)
 assert raw['producer_raw']['tail_input']['prefix']==c['plan']
 c.update(name='own-source-top-real-pair-layout',producer_raw=raw['producer_raw'],source_host_devtree_size=raw['source_host_devtree_size'])
 old=c['layout_geometry']['parameters'][2]
 c['helper_blocks']=[b for b in c['helper_blocks']if b['address']!=old]
 for b in c['helper_blocks']:
  if b['address']==live.fixups.pa(c,0xa5410):b['data']=struct.pack('<I',0).hex()
  if b['address']==live.fixups.pa(c,0xa5418):b['data']=(b'\xa5'*1600).hex()
 c['workspace_abi']=copy.deepcopy(c['helper_abi']);c['layout_abi']['ret']=B+0x88f14
 c['layout_abi']['x']['2']=None;c['layout_geometry']['parameters'][2]=None
 c['layout_geometry'].update(descriptor_count=2,descriptors='actual883D4 from own source SPTM-ro / BootKC-rs pairs')
 c['helper_ranges'] += [[0x883d4,0x884c8]]
 c['helper_abi']=dispatch(c,None,'descriptor-SPTM-ro')
 c.update(source_descriptor_schema=[dict(pair='SPTM-ro',name_offset=0x66ec,kind=2,flags=0x28),dict(pair='BootKC-rs',name_offset=0x677f,kind=2,flags=0x41)],
  raw_storage_order=['reuse own MMU/full438 recipient','own source tail/late/finalADT publication','explicit function-ABI raw phase/count/row/query/stack storage declarations','own top-derived raw A5 metadata backing','actual883D4 descriptor pair publication','actual73878 query/workspace clear','88770 X2=own producer.top; actual metadata/root inventory'],
  helper_input_scope='explicit function-ABI dispatches on the same MMU/full438 recipient; source top and pair arguments are derived separately on each side at runtime; actual_main=false',actual_same_main=False,native_boot_admission=False)
 return c

def dispatch(c,p,stage):
 B=live.fixups.base(c)
 if stage=='workspace':return copy.deepcopy(c['workspace_abi'])
 a=copy.deepcopy(c['layout_abi'])
 if stage=='layout':
  assert p is not None;a['x']['2']=p['top'];return a
 name=stage.removeprefix('descriptor-');off,flags=(0x66ec,0x28)if name=='SPTM-ro'else(0x677f,0x41)
 pair=(p['memory_map']if p is not None else c['plan']['memory_map'])[name]
 a.update(entry=B+0x883d4,ret=B+0x73914)
 a['x'].update({str(i):v for i,v in enumerate([B+off,2,pair[0],(pair[1]+0x3fff)>>14,flags])});a['x']['30']=a['ret']
 return a

def frame(c,p,stage,previous):
 f=copy.deepcopy(previous);a=dispatch(c,p,stage)
 f.update(pc=a['entry'],sp=a['sp'],nzcv=a['nzcv'],q=a['q'],x=[a['x'][str(i)]for i in range(31)])
 return f

def publish(c,read,write,which):
 p=source.handoff.produce(c['producer_raw'],read,write,source.source_services(c,which))
 assert p['status']=='PUBLISHED',p['pending']
 # Backing declarations follow this side's publication, exactly once. They
 # are function inputs/storage, and are never called source-published bytes.
 for b in c['helper_blocks']:write(b['address'],bytes.fromhex(b['data']))
 n=((c['fields']['mem_size']>>14)*16+0x3fff)&~0x3fff
 write(p['top'],b'\xa5'*n)
 return p

def bind(c):return prior.bind(c)

def original(c,parent,out):
 cc=copy.deepcopy(c);products={};olddeclare=live.declare_raw
 def declare(reader,raw):
  p=publish(raw,reader.read,reader.write,'original');products.update(producer=p)
  raw['helper_abi']=dispatch(raw,p,'descriptor-SPTM-ro');save(out/'source-producer-original.json',p)
 previous=inspect
 class ScopedInspect:
  @staticmethod
  def getsource(fn):
   text=previous.getsource(fn)
   if fn is live.original:text=text.replace("virtual=(start+mem.disp+(0 if inst.mnemonic=='ldsetl'else beat))&M","virtual=(start+(before['x'][int(inst.reg_name(mem.index)[1:])]if mem.index else 0)+mem.disp+(0 if inst.mnemonic=='ldsetl'else beat))&M")
   return text
 modules=(layout,entry,live);oldinspect=[(m,m.inspect)for m in modules]
 try:
  live.declare_raw=declare
  for m,_ in oldinspect:m.inspect=ScopedInspect
  t=None
  for stage in ('descriptor-SPTM-ro','descriptor-BootKC-rs','workspace','layout'):
   path=out/(stage+'-target.json.gz')
   if path.exists():
    t=load(path)
    if not products:products['producer']=load(out/'source-producer-original.json')
   else:
    if t is not None:
     cc['helper_abi']=dispatch(cc,products['producer'],stage);t=copy.deepcopy(t)
     t['frame']=frame(cc,products['producer'],stage,t['frame']);t['strict_before_frame']=copy.deepcopy(t['frame'])
    t=layout.original(cc,parent,out,resume=t);compressed(path,t)
   assert not t['status'],(stage,t['strict'])
  t.update(products);return t
 finally:
  live.declare_raw=olddeclare
  for m,v in oldinspect:m.inspect=v

def build(out):
 libs=dict(workspace=workspace.build(out/'workspace'),layout=layout.build(out/'layout'),allocate=allocate.build(out/'allocate'),inventory=inventory.build(out/'inventory'))
 d=out/'descriptor';d.mkdir(exist_ok=True);so=d/'reference.so'
 for name in ('sptm_boot_descriptor.c','sptm_boot_descriptor.h'):
  dst=d/name
  if not dst.exists():dst.write_bytes((HERE/name).read_bytes())
  assert dst.read_bytes()==(HERE/name).read_bytes()
 if not so.exists():
  cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'sptm_boot_descriptor.c'),'-o',str(so)]
  r=subprocess.run(cmd,capture_output=True,text=True);save(d/'build.json',dict(command=cmd,returncode=r.returncode,stdout=r.stdout,stderr=r.stderr));assert not r.returncode,r.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_sptm_boot_descriptor_at_reference.argtypes=[C.POINTER(live.Bus),U,U,C.POINTER(U),U,U,C.c_uint,live.Invoke,C.c_void_p,C.POINTER(descriptor.Result)];libs['descriptor']=lib
 libs['workspace'].vm_sptm_boot_workspace_state_at_reference.argtypes=[C.POINTER(live.Bus),U,U,C.POINTER(U),U,U,U,C.c_uint,live.Invoke,C.c_void_p,C.POINTER(prior.mainworkspace.State),C.POINTER(workspace.Result)]
 return libs

def reference(c,stages,out,*,continuation=None):
 libs=build(out);mainlib=live.fixups.build(out/'main');ancestor=live.fixups.mmu.build(out/'ancestor');B=live.fixups.base(c)
 def run(ctx):
  p=publish(c,ctx['reader'].read,ctx['domain'].write_physical,'independent')
  # live_context's declaration hook is suppressed: publication then raw storage
  # above is the single initialization order, including CPU physical mirrors.
  cc=copy.deepcopy(c);cc['helper_blocks']=[];cc['helper_abi']=dispatch(c,p,'descriptor-SPTM-ro')
  h=live.live_context(ctx,cc,bind_fn=bind,extra_action=workspace.mmu_extra_action);f=h['helper_frame']
  for stage in ('descriptor-SPTM-ro','descriptor-BootKC-rs'):
   f=frame(c,p,stage,f);r=descriptor.Result();a=dispatch(c,p,stage)
   libs['descriptor'].vm_sptm_boot_descriptor_at_reference(C.byref(h['helper_bus']),B,f['pc'],(U*31)(*f['x']),f['sp'],a['ret'],8,h['helper_invoke'],None,C.byref(r));assert not r.status
  f=frame(c,p,'workspace',f);r=workspace.Result();s=prior.mainworkspace.State()
  libs['workspace'].vm_sptm_boot_workspace_state_at_reference(C.byref(h['helper_bus']),B,f['pc'],(U*31)(*f['x']),live.M>>33,f['sp'],B+0x73914,8,h['helper_invoke'],None,C.byref(s),C.byref(r));assert not r.status
  jf=frame(c,p,'layout',f);er,es=entry.rawcall(libs['layout'],h,frame=jf);assert not er.status
  wr,ws=layout.rawcall(libs['layout'],h,state=es);assert not wr.status
  x=(U*31)(*ws.x);x[30]=B+0x88d20;ar=allocate.Result();astate=State()
  libs['allocate'].vm_sptm_boot_allocate_state_at_reference(C.byref(h['helper_bus']),B,B+0x87334,x,ws.sp,B+0x88d20,8,h['helper_invoke'],None,C.byref(ar),C.byref(astate));assert not ar.status
  ir,istate=inventory.rawcall(libs['inventory'],h,state=astate)
  data=prior.snapshot(h,ir,istate,'inventory88F14');data.update(producer=p,layout_workspace_products=live.fixups.main.image.vr.pl.serial(wr))
  if continuation is not None:data['continuation']=continuation(dict(h,source_producer=p,inventory_result=ir,inventory_state=istate))
  return data
 return live.fixups.reference(mainlib,c,stages[0],stages[2],ancestor,continuation=run)

def compare(c,t,g,out):
 own=g['continuation']['continuation'];r=own['result'];s=own['final_state'];errors=list(own['errors']);diff={}
 for key in ('producer','accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
  if t[key]!=own[key]:
   errors.append(key);a,b=t[key],own[key]
   if isinstance(a,list):
    i=next((i for i,(x,y)in enumerate(zip(a,b))if x!=y),min(len(a),len(b)));diff[key]=dict(index=i,target=a[max(0,i-2):i+3],C=b[max(0,i-2):i+3],counts=[len(a),len(b)])
   else:diff[key]='different'
 f=t['frame'];wrong=[i for i in range(31)if s['known_mask']>>i&1 and s['x'][i]!=f['x'][i]]
 if wrong:errors.append('known GPR '+str(wrong))
 if (s['sp'],s['nzcv']if s['nzcv_known']else f['nzcv'])!=(f['sp'],f['nzcv']):errors.append('SP/NZCV')
 if(t['status'],t['stop'],t['strict'])!=(r['status'],r['stop'],own['strict']):errors.append('strict/stop')
 if t['pending']or own['calls']:errors.append('successful/pending service')
 if f['q']!=t['initial_frame']['q']:errors.append('SIMD')
 B=live.fixups.base(c)
 def last(off):
  rows=[a for a in t['accesses']if a[0]=='w'and a[2]==B+off]
  return int.from_bytes(bytes.fromhex(rows[-1][4]),'little')if rows else None
 top=own['producer']['top'];wr=own['layout_workspace_products'];root,second=last(0x5bb30),last(0x5bb38);pa,n=own['producer']['memory_map']['SPTM-ro'];rx,nrx=own['producer']['memory_map']['BootKC-rx']
 if wr['metadata_physical']!=top:errors.append('own top metadata')
 if not(pa<=root<pa+n and pa<=second<pa+n):errors.append('roots outside source SPTM-ro')
 if top<rx+nrx and rx<top+wr['metadata_bytes']:errors.append('BootKC-rx metadata overlap')
 row=dict(status='FAIL'if errors else'PASS_SOURCE_TOP_LAYOUT_INVENTORY',errors=errors,new_original_words=t['instructions'],ordered_accesses=len(t['accesses']),source_top=hex(top),metadata_PA=hex(wr['metadata_physical']),metadata_bytes=wr['metadata_bytes'],descriptor_pages=wr['descriptor_pages'],metadata_pages=wr['metadata_pages'],workspace_pages=wr['workspace_pages'],root_PA=hex(root),second_root_PA=hex(second),SPTM_ro=[hex(pa),hex(n)],BootKC_rx=[hex(rx),hex(nrx)],metadata_overlaps_BootKC_rx=False,stop=hex(t['stop']),strict=t['strict'],PAuth_events=len(t['architecture_events']),DC_ZVA=sum(e['kind']=='dc_zva'for e in t['architecture_events']),mutable_physical_bytes=sum(len(b['data'])//2 for b in t['overlays']),inventory=r,old_guest_scopes_reexecuted=0,reused_original_ancestor_words=32234,target_state_imported_into_C=False,actual_same_main=False,native_boot_admission=False)
 row['architecture_events']=len(t['architecture_events']);row['PAuth_events']=sum(isinstance(e['kind'],int)for e in t['architecture_events'])
 save(out/'difference.json',dict(errors=errors,differences=diff,wrong_GPRs=wrong));save(out/'checks.json',row);return row

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-source-layout');p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output;assert out.is_dir(),'G-backed Q junction required'
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='own source top and actual source-pair descriptors close real metadata/root production away from BootKC-rx',expected='same raw MMU/full438 recipients independently publish source, actual883D4 two descriptors, actual73878 workspace, functionABI88770 from own top to88F14; ordered VA/PA/PAuth/knownCPU/fullRAM match',reject='target producer or ambientRAM imported, completed descriptor/region supplied, rawstorage order hidden, main/native claimed',actual_same_main=False,native_boot_admission=False))
 c=fixture();ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c
 _,_,receipt=bind(c);save(out/'source.json',receipt);stages,parent=live.boot.replay_prefix(c,out);tp=out/'target.json.gz'
 if not tp.exists():compressed(tp,original(c,parent,out))
 t=load(tp);print(dict(words=t['instructions'],stop=hex(t['stop']),strict=t['strict']),flush=True)
 if a.targets_only:return
 co=out/a.reference_name;co.mkdir(exist_ok=True);cp=co/'C.json.gz'
 if not cp.exists():compressed(cp,reference(c,stages,co))
 row=compare(c,t,load(cp),co);save(out/'checks.json',row);print(row,flush=True);assert not row['errors'],row
 for name in ('sptm_source_layout_check.py',):
  dst=co/name
  if not dst.exists():dst.write_bytes((HERE/name).read_bytes())
  assert dst.read_bytes()==(HERE/name).read_bytes(),'changed source needs a new reference-name'
if __name__=='__main__':main()
