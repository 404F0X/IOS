"""Actual8789C restricted-leaf removal, same fresh MMU/full438 raw ABI."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess
from pathlib import Path
import sptm_page_permissions_relocated_check as perms
from vnode_reference_check import U,Call,Bus,Invoke,load,save,compressed
live=perms.live;HERE=Path(__file__).resolve().parent;Q=live.Q
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in 'value stop missing width reads writes actions pages cleared reference_updates leaf_calls leaf_slot metadata old_reference new_reference'.split()]+[(n,C.c_uint)for n in ('status','returned')]
State=perms.State

def declare_inputs(k,c,*,atomic=True,reference=2):
 perms.declare_inputs(k,c);B=live.fixups.base(c);dt=c['plan']['memory_map']['DeviceTree'][0];phys=c['fields']['phys_base'];virt=c['fields']['virt_base'];high=lambda a:(virt+a-phys)&live.M
 slot=c['permissions_geometry']['slots'][-1];index=(slot-phys)>>14;meta=dt+0x2c000;metadata_base=(high(meta)-index*16)&live.M;raw=bytearray(b'\xcc'*16);raw[2]=8;struct.pack_into('<H',raw,8,reference)
 c['helper_blocks'] +=[dict(address=live.fixups.pa(c,0x5bb40),data=struct.pack('<QQ',phys,phys+c['fields']['mem_size']).hex()),dict(address=live.fixups.pa(c,0x594e0),data=struct.pack('<Q',metadata_base).hex()),dict(address=meta,data=raw.hex())]
 c['helper_abi']['entry']=B+0x8789c;c['helper_abi']['x']['1']=1;c['helper_ranges']=[[0x8789c,0x87b68],[0x87100,0x872b0],[0x8c08c,0x8c154]]
 c.update(name='unknown-atomic-preserves-cleared-PTE'if not atomic else'zero-reference-real-diagnostic'if not reference else'one-leaf-remove-to-dsb',restrict_geometry=dict(metadata=meta,metadata_VA=high(meta),reference=reference,admit_atomic=atomic),restrict_known_mask=0x7fffffff&~(1<<4),atomic_domain=dict(admit=atomic,processing_elements=1,memory='Normal RAM',operation='actual LDADDH old halfword plus FFFF; serialized C Bus read/write',native_hardware_observation=False),helper_input_scope='explicit8789C VA/pages/raw page tables/metadata ABI; independent actualMMU/full438; unknown inherited X4',native_boot_admission=False,actual_main_continuity=False)
 return c['restrict_geometry']
def fixture(**kw):
 c=live.boot.fixture();declare_inputs(None,c,**kw);return c
def abi(c):return copy.deepcopy(c['helper_abi'])
def bind(c):return live.bind(c)
def architecture_event(pc,word,known,atomic):return dict(kind=11,pc=pc,operand=word,known=known,domain='explicit single-PE Normal-RAM atomic'if atomic else'unknown barrier')

def original(c,parent,out):
 text=inspect.getsource(live.original);marker='    ns=dict(vars(fixups));'
 patch=r'''    text=text.replace("inst.mnemonic=='ldsetl'", "inst.mnemonic in('ldsetl','ldaddh')")
    execute='  try:u.emu_start(pc,0,count=1)'
    text=text.replace(execute,"""  if op in('dsb','isb','ldaddh'):
   word=int.from_bytes(w[pc],'little');atomic=op=='ldaddh';known=atomic and c['atomic_domain']['admit']
   events.append(architecture_event(pc,word,known,atomic))
   if not known:code(u,pc,4,None);strict.append([3,pc,word,0]);break
"""+execute)
    text=text.replace('except uc.UcError as error:', 'except uc.UcError as error:\n   if strict:break')
    text=text.replace('   reader.read(a,n)\n   page=a&~0xfff', "   try:reader.read(a,n)\n   except Unbacked as error:\n    strict.append([1,u.reg_read(A.UC_ARM64_REG_PC),a,n,str(error)]);return False\n   page=a&~0xfff")
'''
 assert marker in text;text=text.replace(marker,patch+marker);text=text.replace('declare_raw=declare_raw)', 'declare_raw=declare_raw,architecture_event=architecture_event)');ns=dict(vars(live),architecture_event=architecture_event);exec(compile(text,__file__+':actual-original','exec'),ns);t=ns['original'](c,parent,out,bind_fn=bind)
 if t['status']==4 and not t['pending'] and t['trace']:
  _,d,_=bind(c);pc=t['trace'][-1];op,args=d[pc]
  if op=='bl':
   assert int(args.removeprefix('#'),0)==t['stop']and t['frame']['x'][30]==pc+4;t['pending']=[dict(pc=pc,target=t['stop'],return_pc=pc+4,arguments=t['frame']['x'][:8])]
 return t

def extra_action(kind,pc,operand,out,h):
 assert kind==11;word=int.from_bytes(h['helper_words'][pc],'little');assert operand==word
 atomic=h['helper_decoded'][pc][0]=='ldaddh';known=atomic and h['domain'].c['atomic_domain']['admit'];h['helper_events'].append(architecture_event(pc,word,known,atomic))
 if not known:h['helper_strict'].append([3,pc,word,0])
 return known

def bindlib(lib):
 lib.vm_sptm_boot_restrict_state_at_reference.argtypes=[C.POINTER(Bus),U,U,C.POINTER(State),U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result),C.POINTER(State)];lib.vm_sptm_boot_restrict_state_at_reference.restype=C.c_int;return lib

def build(out):
 out.mkdir(parents=True,exist_ok=True);units=('sptm_boot_restrict.c','sptm_page_permissions.c')
 for name in [*units,*[n[:-2]+'.h'for n in units]]:
  p=out/name
  if not p.exists():p.write_bytes((HERE/name).read_bytes())
  assert p.read_bytes()==(HERE/name).read_bytes(),'changed C requires new reference-name'
 so=out/'reference.so'
 if not so.exists():
  cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(HERE/n)for n in units],'-o',str(so)]
  p=subprocess.run(cmd,capture_output=True,text=True);save(out/'build.json',dict(command=cmd,returncode=p.returncode,stdout=p.stdout,stderr=p.stderr));assert not p.returncode,p.stderr
 return bindlib(C.CDLL(str(so.resolve())))

def rawcall(lib,h,*,state=None,base=None,entry=None,ret=None):
 f=h['helper_frame'];c=h['domain'].c;B=live.fixups.base(c)if base is None else base;r=Result();s=State()
 if state is None:state=State((U*31)(*f['x']),c['restrict_known_mask'],f['sp'],f['nzcv'],1,1)
 lib.vm_sptm_boot_restrict_state_at_reference(C.byref(h['helper_bus']),B,f['pc']if entry is None else entry,C.byref(state),c['helper_abi']['ret']if ret is None else ret,8,h['helper_invoke'],None,C.byref(r),C.byref(s));return r,s

def reference(lib,c,stages,out,*,continuation=None):
 mainlib=live.fixups.build(out/'main');parentlib=live.fixups.mmu.build(out/'ancestor')
 def run(ctx):
  h=live.live_context(ctx,c,bind_fn=bind,extra_action=extra_action);r,s=rawcall(lib,h);data=copy.deepcopy(live.finish(h,r));data['final_state']=live.fixups.main.image.vr.pl.serial(s)
  if continuation is not None:data['continuation']=continuation(dict(h,restrict_result=r,restrict_state=s))
  return data
 return live.fixups.reference(mainlib,c,stages[0],stages[2],parentlib,continuation=run)

def compare(c,t,g,out):
 own=g['continuation']['continuation'];r=own['result'];s=own['final_state'];errors=list(own['errors']);diff={}
 for key in ('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
  if t[key]!=own[key]:
   errors.append(key)
   if isinstance(t[key],list):
    j=next((j for j,(a,b)in enumerate(zip(t[key],own[key]))if a!=b),min(len(t[key]),len(own[key])));diff[key]=dict(index=j,counts=[len(t[key]),len(own[key])],target=t[key][max(0,j-1):j+3],C=own[key][max(0,j-1):j+3])
   else:diff[key]='different'
 if(t['status'],t['stop'],t['strict'])!=(r['status'],r['stop'],own['strict']):errors.append('strict/status')
 if len(t['pending'])!=len(own['calls']):errors.append('pending count')
 for a,b in zip(t['pending'],own['calls']):
  if any(a[k]!=b[k]for k in('pc','target','return_pc','arguments')):errors.append('real pending arguments')
 f=t['strict_before_frame']if t['status']in(1,2)else t['frame'];wrong=[n for n in range(31)if s['known_mask']>>n&1 and s['x'][n]!=f['x'][n]]
 if wrong:errors.append('known GPR '+str(wrong))
 if s['sp_known']and s['sp']!=f['sp']:errors.append('known SP')
 if s['nzcv_known']and s['nzcv']!=f['nzcv']:errors.append('known NZCV')
 if s['known_mask']>>4&1:errors.append('inherited unknown X4 promoted')
 if f['q']!=t['initial_frame']['q']:errors.append('preserved SIMD')
 geo=c['restrict_geometry'];B=live.fixups.base(c)
 if r['cleared']!=1 or r['leaf_calls']!=1:errors.append('actual leaf clear')
 if not geo['admit_atomic']:
  if r['reference_updates']or r['stop']!=B+0x87918:errors.append('atomic must remain strict')
 elif not geo['reference']:
  if r['reference_updates']!=1 or r['new_reference']!=0xffff or r['pending']['pc']!=B+0x87a04:errors.append('underflow committed before real diagnostic')
 elif r['reference_updates']!=1 or r['new_reference']!=1 or r['stop']!=B+0x8792c:errors.append('decrement before real DSB')
 row=dict(name=c['name'],status='FAIL'if errors else'PASS',errors=errors,new_original_words=t['instructions'],ordered_accesses=len(t['accesses']),PAuth_events=sum(e['kind']in(17,18)for e in t['architecture_events']),stop=hex(t['stop']),strict=t['strict'],known_mask=hex(s['known_mask']),cleared=r['cleared'],reference_updates=r['reference_updates'],new_reference=r['new_reference'],returned=r['returned'],mutable_physical_bytes=sum(len(v['data'])//2 for v in t['overlays']),MMU_enabled=t['MMU_enabled'],high_VA_alias_installed=t['high_VA_alias_installed'])
 save(out/(c['name']+'-difference.json'),dict(**row,difference=diff,wrong_GPRs=wrong,final_state=s,original_frame=f));return row

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-boot-restrict-relocated');p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output.resolve();assert out.is_dir(),'G-backed output required'
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='8789C actually clears one leaf, calls real87A74 and8C08C, then decrements PTE-page halfword references via actual87918 LDADDH; unknown atomic stops before retirement; zero old reference commitsFFFF then diagnoses',expected='all private frames/VA-PA/PAuth/keys/knownCPU and complete RAM/order match independent C; default barriers strict8792C',reject='fake atomic/hardware/TLB success, target state supplied to C, guest ancestor rerun, omitted signed stack or failed partial-state preservation',native_boot_admission=False,actual_main_continuity=False))
 items=[fixture(),fixture(atomic=False),fixture(reference=0)];ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,items)
 assert load(ip)==items
 stages,parent=live.boot.replay_prefix(items[0],out);targets=[]
 for c in items:
  co=out/c['name'];co.mkdir(exist_ok=True);tp=co/'target.json.gz'
  if not tp.exists():
   _,_,source=bind(c);save(co/'source.json',source);compressed(tp,original(c,parent,co))
  t=load(tp);targets.append(t);print(dict(name=c['name'],words=t['instructions'],stop=hex(t['stop']),strict=t['strict']),flush=True)
 if a.targets_only:return
 co=out/a.reference_name;lib=build(co);rows=[]
 for c,t in zip(items,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c,stages,co))
  rows.append(compare(c,t,load(cp),co))
 result=dict(status='FAIL'if any(r['errors']for r in rows)else'PASS_SPTM_BOOT_RESTRICT_RELOCATED',cases=rows,new_original_words=sum(r['new_original_words']for r in rows),old_passed_guest_scopes_reexecuted=0,C_independent_raw_ancestor=True,target_state_imported_into_C=False,successful_callee_services=0,actual_main_continuity=False)
 save(co/'checks.json',result);save(out/'checks.json',result);print(result)
 if result['status']=='FAIL':raise SystemExit(1)
if __name__=='__main__':main()
