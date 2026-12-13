"""Live88770 frame: raw workspace to before first allocator88D1C."""
from __future__ import annotations
import argparse,ast,copy,ctypes as C,inspect,struct,subprocess
from pathlib import Path
import sptm_boot_layout_entry_relocated_check as entry
live=entry.live;HERE=entry.HERE;Q=entry.Q
U,Call,Bus,Invoke,load,save,compressed=entry.U,entry.Call,entry.Bus,entry.Invoke,entry.load,entry.save,entry.compressed
State=entry.State;LayoutState=State
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in 'value stop missing width reads writes actions metadata_virtual metadata_physical metadata_bytes descriptor_pages metadata_pages workspace_pages'.split()]+[(n,C.c_uint)for n in ('status','returned')]

def declare_inputs(k,c,*,bad_kind=False,full_ram=False):
 del k
 entry.declare_inputs(None,c);B=live.fixups.base(c);p=c['fields']['phys_base']if full_ram else c['plan']['allocation_abi']['guest_base'];v=(c['fields']['virt_base']+p-c['fields']['phys_base'])&live.M;high=lambda pa:(pa-p+v)&live.M
 first=c['plan']['allocation_abi']['guest_base']+0x180000;size=c['fields']['mem_size']if full_ram else 0x800000;metadata_bytes=(((size>>14)*16)+0x3fff)&~0x3fff
 # This new functionABI starts with raw descriptors, never old layout output.
 specs=[(0x200000,2,11,0x20),(0x300000,1,11,0x40),(0x100000,16,11 if bad_kind else 2,4)]
 raw=bytearray(b'\xa5'*1600);rows=[]
 for i,(off,pages,kind,flags)in enumerate(specs):
  name=B+[0x69e4,0x69ef,0x69f5][i];struct.pack_into('<Q',raw,i*40,name);raw[i*40+8]=kind;struct.pack_into('<Q',raw,i*40+16,p+off);struct.pack_into('<I',raw,i*40+32,pages);raw[i*40+36]=flags
  rows.append(dict(name=name,physical=p+off,pages=pages,kind=kind,flags=flags,assigned_VA='rawA5'))
 replacements={live.fixups.pa(c,0xa5410):struct.pack('<I',len(rows)),live.fixups.pa(c,0xa5418):raw}
 for b in c['helper_blocks']:
  if b['address']in replacements:b['data']=bytes(replacements[b['address']]).hex()
 # Eight MiB software component extent needs one16KiB metadata page. The
 # actual MMU ancestor still owns its separately computed original RAM map.
 c['helper_abi']['x'].update({str(i):value for i,value in enumerate([v,p,first,size])});c['helper_abi']['ret']=B+0x88d1c
 c['helper_blocks'] += [dict(address=live.fixups.pa(c,0x59250),data=struct.pack('<Q',high(p+0x100000)).hex()),dict(address=live.fixups.pa(c,0x59218),data=struct.pack('<Q',high(p+0x140000)).hex()),dict(address=live.fixups.pa(c,0x594e0),data=(b'\xa5'*8).hex()),dict(address=live.fixups.pa(c,0x59258),data=(b'\xa5'*16).hex()),dict(address=first,data=(b'\xa5'*metadata_bytes).hex())]
 c['helper_ranges']=[[0x88770,0x88d1c],[0x87a74,0x87b68],[0x89b90,0x89bc8],[0x8c08c,0x8c154],[0x6dcbc,0x6dcd8],[0x6b9e0,0x6ba44],[0x6bac0,0x6bb28]]
 c['layout_geometry'].update(parameters=[v,p,first,size],descriptor_count=len(rows),descriptors=rows)
 c.update(name=('full-ram-'if full_ram else'')+('workspace-kind-error'if bad_kind else'workspace-kind2'),workspace_geometry=dict(begin_PA=p+0x100000,end_PA=p+0x140000,metadata_PA=first,metadata_bytes=metadata_bytes),helper_input_scope='explicit raw88770 functionABI, raw workspace bounds/kind descriptor and backing; each side independently produces active layout frame and metadata on its own actualMMU/full438 recipient',actual_same_main=False,raw_workspace_bounds_are_function_inputs=True)
 if full_ram:
  import sptm_boot_workspace_relocated_check as workspace
  c['workspace_cpu_policy']=copy.deepcopy(workspace.CPU)
 return c['workspace_geometry']

def fixture(*,bad_kind=False,full_ram=False):
 c=live.boot.fixture();declare_inputs(None,c,bad_kind=bad_kind,full_ram=full_ram);return c
def abi(c):return copy.deepcopy(c['helper_abi'])
def bind(c):return entry.bind(c)

def original(c,parent,out,*,resume=None):
 # Reuse the already proved MMU/PAuth runner, adding its indexed LDR support.
 # Resume uses only the original's own saved Frame/overlays and never re-seeds.
 if resume is not None and resume.get('status')==0:
  resume=copy.deepcopy(resume);resume['strict_before_frame']=copy.deepcopy(resume['frame'])
 text=inspect.getsource(entry.original)
 text=text.replace("inst.mnemonic=='ldr'and", "inst.mnemonic in('ldr','ldrb')and")
 text=text.replace('def original(c,parent,out):','def original(c,parent,out,*,resume=None):')
 text=text.replace("text=inspect.getsource(live.original);marker=", "text=inspect.getsource(live.original);text=text.replace('def original(c,parent,out,*,bind_fn=bind):','def original(c,parent,out,*,bind_fn=bind,resume=None):');text=text.replace(\"return ns['original'](c,parent,out)\",\"return ns['original'](c,parent,out,resume=resume)\");marker=")
 text=text.replace("text=text.replace(marker,patch+marker)","text=text.replace(marker,patch+DC_PATCH+\"    text=text.replace('declare_raw(reader,c)','if resume is None:declare_raw(reader,c)')\\n\"+marker)")
 text=text.replace("ns['original'](c,parent,out,bind_fn=bind)","ns['original'](c,parent,out,bind_fn=bind,resume=resume)")
 dc_patch=''
 if c.get('workspace_cpu_policy'):
  import sptm_boot_workspace_relocated_check as workspace
  node=ast.parse(inspect.getsource(workspace.mmu_original));dc_patch=next(ast.literal_eval(n.value)for n in ast.walk(node)if isinstance(n,ast.Assign)and any(isinstance(t,ast.Name)and t.id=='patch'for t in n.targets))
  lo=dc_patch.index("    text=text.replace('  trace.append(pc)'");hi=dc_patch.index('    execute=',lo);dc_patch=dc_patch[:lo]+dc_patch[hi:]
 ns=dict(vars(entry));ns.update(bind=bind,DC_PATCH=dc_patch);exec(compile(text,__file__+':actual-original','exec'),ns)
 return ns['original'](c,parent,out,resume=resume)

def bindlib(lib):
 entry.bindlib(lib);lib.vm_sptm_boot_layout_workspace_state_at_reference.argtypes=[C.POINTER(Bus),U,U,C.POINTER(State),C.c_uint,Invoke,C.c_void_p,C.POINTER(Result),C.POINTER(State)];lib.vm_sptm_boot_layout_workspace_state_at_reference.restype=C.c_int;return lib
def build(out):
 out.mkdir(parents=True,exist_ok=True)
 names=['sptm_boot_layout_workspace.c','sptm_boot_layout_workspace.h','sptm_boot_layout_entry.c','sptm_boot_layout_entry.h','sptm_bzero.c','sptm_bzero.h']
 for name in names:
  dest=out/name
  if not dest.exists():dest.write_bytes((HERE/name).read_bytes())
  assert dest.read_bytes()==(HERE/name).read_bytes(),'changed source requires a new reference-name'
 so=out/'reference.so'
 if not so.exists():
  cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[str(HERE/n)for n in names if n.endswith('.c')]+['-o',str(so)];p=subprocess.run(cmd,capture_output=True,text=True);save(out/'build.json',dict(command=cmd,returncode=p.returncode,stdout=p.stdout,stderr=p.stderr));assert not p.returncode,p.stderr
 return bindlib(C.CDLL(str(so.resolve())))
def rawcall(lib,h,*,state=None,base=None,pc=None):
 s=state if state is not None else h['layout_entry_state'];B=live.fixups.base(h['domain'].c)if base is None else base;r=Result();out=State()
 lib.vm_sptm_boot_layout_workspace_state_at_reference(C.byref(h['helper_bus']),B,B+0x88a78 if pc is None else pc,C.byref(s),8,h['helper_invoke'],None,C.byref(r),C.byref(out));return r,out
def reference(lib,c,stages,out,*,continuation=None):
 mainlib=live.fixups.build(out/'main');parentlib=live.fixups.mmu.build(out/'ancestor')
 def run(ctx):
  import sptm_boot_workspace_relocated_check as workspace
  h=live.live_context(ctx,c,bind_fn=bind,extra_action=workspace.mmu_extra_action);before=len(h['helper_accesses']);er,es=entry.rawcall(lib,h);assert not er.status
  entry_accesses=len(h['helper_accesses'])-before;h.update(layout_entry_result=er,layout_entry_state=es);r,s=rawcall(lib,h)
  data=copy.deepcopy(live.finish(h,r));data['final_state']=live.fixups.main.image.vr.pl.serial(s);data['layout_entry_accesses']=entry_accesses
  if continuation is not None:data['continuation']=continuation(dict(h,workspace_result=r,workspace_state=s))
  return data
 return live.fixups.reference(mainlib,c,stages[0],stages[2],parentlib,continuation=run)
def compare(c,t,g,out):
 own=g['continuation']['continuation'];r=own['result'];s=own['final_state'];errors=list(own['errors']);diff={}
 for key in ('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
  if t[key]!=own[key]:
   errors.append(key);a,b=t[key],own[key];diff[key]=next(((i,x,y)for i,(x,y)in enumerate(zip(a,b))if x!=y),dict(target_length=len(a),C_length=len(b)))if isinstance(a,list)else'different'
 if(t['status'],t['stop'],t['strict'])!=(r['status'],r['stop'],own['strict']):errors.append('strict/status')
 if t['pending']or own['calls']:errors.append('unexpected pending/service')
 f=t['strict_before_frame']if t['status']in(1,2)else t['frame'];wrong=[n for n in range(31)if s['known_mask']>>n&1 and s['x'][n]!=f['x'][n]]
 if wrong:errors.append('known GPR '+str(wrong))
 if s['sp']!=f['sp']:errors.append('SP')
 if s['nzcv_known']and s['nzcv']!=f['nzcv']:errors.append('NZCV')
 if f['q']!=t['initial_frame']['q']:errors.append('SIMD')
 row=dict(name=c['name'],status='FAIL'if errors else'PASS',errors=errors,new_original_words=t['instructions'],ordered_accesses=len(t['accesses']),workspace_accesses=len(t['accesses'])-own['layout_entry_accesses'],PAuth_events=sum(isinstance(e['kind'],int)for e in t['architecture_events']),DC_ZVA=sum(e['kind']=='dc_zva'for e in t['architecture_events']),stop=hex(t['stop']),strict=t['strict'],known_mask=hex(s['known_mask']),metadata_PA=hex(r['metadata_physical']),metadata_VA=hex(r['metadata_virtual']),metadata_bytes=r['metadata_bytes'],descriptor_pages=r['descriptor_pages'],metadata_pages=r['metadata_pages'],workspace_pages=r['workspace_pages'],mutable_physical_bytes=sum(len(v['data'])//2 for v in t['overlays']),MMU_enabled=t['MMU_enabled'],returned=r['returned'])
 save(out/(c['name']+'-difference.json'),dict(**row,difference=diff,wrong_GPRs=wrong,final_state=s,original_frame=f));return row
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path);p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true');p.add_argument('--full-ram',action='store_true');a=p.parse_args();out=(a.output or Q/'sptm-boot-layout-workspace-relocated'/('full-ram'if a.full_ram else'mapped-capacity')).resolve();assert out.parent.is_dir(),'G-backed output junction required';out.mkdir(exist_ok=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='new raw88770 ABI creates active prefix, then metadata/one-page zero/descriptor kind writes validate16workspace pages to88D1C; mismatched raw workspace kind preserves all metadata writes and stops89A90',expected='all ordered VA/PA/privateRAM/activePAuth/knownCPU/strict agree independently on both recipients; x0=2,x1=1,x2=0 before first allocator',reject='targetRAM/Frame/keys imported into C, old guest scopes rerun, fabricated workspace producer/nativeinventory or successful callee service',actual_same_main=False,native_boot_admission=False))
 items=[fixture(full_ram=True)]if a.full_ram else[fixture(),fixture(bad_kind=True)];ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,items)
 assert load(ip)==items
 stages,parent=live.boot.replay_prefix(items[0],out);targets=[]
 for c in items:
  co=out/c['name'];co.mkdir(exist_ok=True);ip=co/'input.json.gz';tp=co/'target.json.gz'
  if not ip.exists():compressed(ip,c)
  if not tp.exists():
   _,_,source=bind(c);save(co/'source.json',source);failed=sorted(co.glob('harness-failure-*.json.gz'));resume=load(failed[-1])if failed else None
   compressed(tp,original(c,parent,co,resume=resume))
  t=load(tp);targets.append(t);print(dict(name=c['name'],words=t['instructions'],stop=hex(t['stop']),strict=t['strict']),flush=True)
 if a.targets_only:return
 co=out/a.reference_name;lib=build(co);rows=[]
 for c,t in zip(items,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c,stages,co))
  rows.append(compare(c,t,load(cp),co))
 result=dict(status='FAIL'if any(r['errors']for r in rows)else'PASS_SPTM_BOOT_LAYOUT_WORKSPACE_RELOCATED',cases=rows,new_original_words=sum(r['new_original_words']for r in rows),reused_original_ancestor_words=32234,old_passed_guest_scopes_reexecuted=0,C_independent_raw_ancestor=True,target_state_imported_into_C=False,successful_callee_services=0,actual_same_main=False)
 save(co/'checks.json',result);save(out/'checks.json',result);print(result)
 if result['status']=='FAIL':raise SystemExit(1)
if __name__=='__main__':main()
