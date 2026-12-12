"""Relocated six-optional -> required BootArgs/two-optional on one live Bus."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess
from pathlib import Path
import sptm_memmove_relocated_check as live
from secure_dt_check import encode_node
from vnode_reference_check import U,Call,Bus,Invoke,load,save,compressed
HERE=Path(__file__).resolve().parent;Q=live.Q
NAMES=('RTBuddySeg','SEPFW','SEPPatches','uStuff','preoslog','SPTMDebug')
class OptionalResult(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in 'value stop missing width reads writes actions queries appended skipped count descriptor'.split()]+[(n,C.c_uint)for n in ('status','returned')]
class RuntimeResult(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in 'value stop missing width reads writes actions required_queries optional_queries appended skipped count descriptor'.split()]+[(n,C.c_uint)for n in ('status','returned')]
class State(C.Structure):
 _fields_=[('x',U*31)]+[(n,U)for n in 'known_mask sp nzcv'.split()]+[(n,C.c_uint)for n in ('sp_known','nzcv_known')]
OptionalState=State
RuntimeState=State
Result=RuntimeResult


def declare_inputs(k,c,*,variant='nine-present'):
 """Raw internal main ABI. Blob pairs declare metadata, no blob contents.

 Existing main integrations call the C entry on their own published DT/global
 environment; they do not install this standalone fixture's helper blocks.
 """
 del k
 B=live.fixups.base(c);dt=c['plan']['memory_map']['DeviceTree'][0];phys=c['fields']['phys_base'];virt=c['fields']['virt_base'];high=lambda a:(virt+a-phys)&live.M
 props={'name':b'memory-map\0'};pairs={};count=0
 if variant=='nine-present':
  for i,name in enumerate(NAMES):pairs[name]=(0x3012000000+i*0x100000,0x4001 if i&1 else 0x4000)
  pairs.update(BootArgs=(c['bootargs_address'],0x4000),ExclaveOSIntegrityCatalog=(0x3013000000,0x4001),ExclaveOSTrustCache=(0x3013100000,0x8000))
 elif variant=='count39-partial':
  pairs={name:(0x3012000000+i*0x100000,0x4000)for i,name in enumerate(NAMES[:2])};count=39
 elif variant!='missing-required-BootArgs':raise ValueError(variant)
 props.update({name:struct.pack('<QQ',*pair)for name,pair in pairs.items()})
 raw=encode_node(props);node_pa=dt+0x1000;wrapper_pa=dt+0x2000;stack_pa=dt+0x4000;sp=high(stack_pa+0x3000)
 blocks=[dict(address=node_pa,data=raw.hex()),dict(address=wrapper_pa,data=struct.pack('<QQ',high(node_pa),len(raw)).hex()),dict(address=stack_pa,data=(b'\xcc'*0x4000).hex()),
  dict(address=live.fixups.pa(c,0x586f8),data=struct.pack('<Q',high(node_pa)).hex()),dict(address=live.fixups.pa(c,0x589a0),data=struct.pack('<Q',high(wrapper_pa)).hex()),
  dict(address=live.fixups.pa(c,0xa53f8),data=struct.pack('<Q',5).hex()),dict(address=live.fixups.pa(c,0xa5410),data=struct.pack('<I',count).hex()),dict(address=live.fixups.pa(c,0xa5418),data=(b'\xa5'*(40*40)).hex())]
 x={str(n):0x61bc000000000000+n*0x01010101 for n in range(31)};x.update({'20':B+0x58000,'22':B+0x58000,'28':B+0xa53f8,'29':sp+0xc0,'30':B+0x74664})
 c.update(name=variant,helper_abi=dict(entry=B+0x74664,ret=B+0x74d38,x=x,sp=sp,q=bytes(512).hex(),nzcv=2),helper_blocks=blocks,
  helper_ranges=[[0x74664,0x74d38],[0x7513c,0x75198],[0x726a0,0x72924],[0x6be10,0x6bef8],[0x6dc94,0x6dc9c]],helper_action_kinds={'retab':18},
  runtime_geometry=dict(base=B,node=high(node_pa),wrapper=high(wrapper_pa),sp=sp,fp=sp+0xc0,initial_count=count,phase=5,raw_pairs={name:list(pair)for name,pair in pairs.items()}),
  helper_input_scope='explicit74664 internal main function ABI; source raw DT/range metadata/count/phase/backing; each side independently computes actual MMU/full438 ancestor',native_boot_admission=False,blob_contents_declared=False,complete_BootArgs_declared=False,actual_main_continuity=False)
 return c['runtime_geometry']


def fixture(variant='nine-present'):
 c=live.boot.fixture();declare_inputs(None,c,variant=variant);return c


def abi(c):return copy.deepcopy(c['helper_abi'])
def bind(c):return live.bind(c)


def original(c,parent,out):
 # Only extend effective-address annotation for the existing bound indexed
 # byte accesses. The real CPU's PA is checked against its own page tables.
 text=inspect.getsource(live.original);marker='    ns=dict(vars(fixups));'
 patch='''    text=text.replace('assert len(operands)==1;mem=operands[0];assert not mem.index', 'assert len(operands)==1;mem=operands[0]')
    text=text.replace("virtual=(start+mem.disp+(0 if inst.mnemonic=='ldsetl'else beat))&M", """index=0
    if mem.index:
     assert inst.mnemonic in('ldrb','strb')and inst.reg_name(mem.index).startswith('x')and not inst.operands[-1].ext and not inst.operands[-1].shift.type
     index=before['x'][int(inst.reg_name(mem.index)[1:])]
    virtual=(start+index+mem.disp+(0 if inst.mnemonic=='ldsetl'else beat))&M""")
    text=text.replace('strict.append([4,pc,pc,0]);break', "strict.append([4,pc,pc,0]);pending.append(dict(pc=main.oracle.original_callsite(trace,d,u.reg_read(rid(30))),target=pc,return_pc=u.reg_read(rid(30)),arguments=[u.reg_read(rid(j))for j in range(8)]));break")
    text=text.replace('  trace.append(pc)', """  except Exception as error:
   compressed(out/('harness-failure-'+hex(pc)+'.json.gz'),dict(error=repr(error),pc=pc,frame=frame(),strict_before_frame=before,initial_frame=initial,strict=strict,invalid=invalid,trace=trace,fetches=fetches,accesses=accesses,translated_accesses=translated,architecture_events=events,overlays=reader.state()['overlays'],standard_pauth_keys={name:u.cpr_read(*enc)for name,enc in mmu.prior.KEY_ENCODINGS.items()}))
   raise
  trace.append(pc)""")
'''
 assert marker in text;text=text.replace(marker,patch+marker);ns=dict(vars(live));exec(compile(text,__file__+':actual-original','exec'),ns)
 return ns['original'](c,parent,out,bind_fn=bind)


def bindlib(lib):
 args=[C.POINTER(Bus),U,U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p]
 for name,result in [('sptm_optional_blobs',OptionalResult),('sptm_boot_runtime_blobs',RuntimeResult)]:
  f=getattr(lib,'vm_'+name+'_at_reference');f.argtypes=args+[C.POINTER(result)];f.restype=C.c_int
  f=getattr(lib,'vm_'+name+'_state_at_reference');f.argtypes=args+[C.POINTER(result),C.POINTER(State)];f.restype=C.c_int
 return lib


def build(out):
 out.mkdir(parents=True,exist_ok=True);units=['sptm_optional_blobs.c','sptm_boot_runtime_blobs.c','sptm_debug_header.c']
 for name in units+[n[:-2]+'.h'for n in units]:
  p=out/name
  if not p.exists():p.write_bytes((HERE/name).read_bytes())
  assert p.read_bytes()==(HERE/name).read_bytes(),'changed C requires a new reference-name'
 so=out/'reference.so'
 if not so.exists():
  cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(HERE/n)for n in units],'-o',str(so)]
  p=subprocess.run(cmd,capture_output=True,text=True);save(out/'build.json',dict(command=cmd,returncode=p.returncode,stdout=p.stdout,stderr=p.stderr));assert not p.returncode,p.stderr
 return bindlib(C.CDLL(str(so.resolve())))


def rawcall(lib,h,*,frame=None,base=None,runtime=False):
 f=frame or h['helper_frame'];B=live.fixups.base(h['domain'].c)if base is None else base;s=State();r=RuntimeResult()if runtime else OptionalResult()
 name='sptm_boot_runtime_blobs'if runtime else'sptm_optional_blobs'
 getattr(lib,'vm_'+name+'_state_at_reference')(C.byref(h['helper_bus']),B,f['pc'],(U*31)(*f['x']),f['sp'],B+(0x74d38 if runtime else 0x74a6c),8,h['helper_invoke'],None,C.byref(r),C.byref(s));return r,s


def output_known_mask(state,input_mask):
 # The last query independently writes main X19; other callee registers inherit.
 preserved=0x3ff80000&~(1<<19)
 return state.known_mask&(~preserved|input_mask)


def reference(lib,c,stages,out,*,continuation=None):
 mainlib=live.fixups.build(out/'main');parentlib=live.fixups.mmu.build(out/'ancestor')
 def run(ctx):
  h=live.live_context(ctx,c,bind_fn=bind);o,os=rawcall(lib,h);first_accesses=len(h['helper_accesses']);r=o;s=os;rr=None
  if not o.status:
   # C's own preceding producer supplies the live callee-saved values. No
   # original output Frame, globals or count is installed between stages.
   f=dict(pc=o.stop,x=list(os.x),sp=os.sp,nzcv=os.nzcv);rr,s=rawcall(lib,h,frame=f,runtime=True);r=rr
  data=copy.deepcopy(live.finish(h,r));serial=live.fixups.main.image.vr.pl.serial
  data.update(optional_result=serial(o),optional_state=serial(os),runtime_result=serial(rr)if rr is not None else None,final_state=serial(s),first_stage_accesses=first_accesses)
  if continuation is not None:data['continuation']=continuation(dict(h,runtime_result=rr,runtime_state=s,optional_result=o,optional_state=os))
  return data
 return live.fixups.reference(mainlib,c,stages[0],stages[2],parentlib,continuation=run)


def compare(c,t,g,out):
 own=g['continuation']['continuation'];r=own['result'];s=own['final_state'];errors=list(own['errors']);diff={}
 for key in ('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
  if t[key]!=own[key]:errors.append(key);diff[key]='different'
 if(t['status'],t['stop'],t['strict'])!=(r['status'],r['stop'],own['strict']):errors.append('strict/status')
 calls=own['calls'];pending=t['pending']
 if len(calls)!=len(pending):errors.append('pending count')
 for a,b in zip(pending,calls):
  if any(a[k]!=b[k]for k in ('pc','target','return_pc'))or a['arguments'][0]!=b['arguments'][0]or b['defined_argument_mask']!=1:errors.append('pending ABI')
 f=t['strict_before_frame']if t['status']in(1,2)else t['frame'];wrong=[n for n in range(31)if s['known_mask']>>n&1 and s['x'][n]!=f['x'][n]]
 if wrong:errors.append('known GPR '+str(wrong))
 if s['sp_known']and s['sp']!=f['sp']:errors.append('known SP')
 if s['nzcv_known']and s['nzcv']!=f['nzcv']:errors.append('known NZCV')
 row=dict(name=c['name'],status='FAIL'if errors else'PASS',errors=errors,new_original_words=t['instructions'],ordered_accesses=len(t['accesses']),PAuth_events=len(t['architecture_events']),
  stop=hex(t['stop']),strict=t['strict'],pending=pending,optional_appended=own['optional_result']['appended'],runtime_appended=own['runtime_result']['appended']if own['runtime_result']else 0,
  final_count=r['count'],known_mask=hex(s['known_mask']),mutable_physical_bytes=sum(len(v['data'])//2 for v in t['overlays']),MMU_enabled=t['MMU_enabled'],high_VA_alias_installed=t['high_VA_alias_installed'])
 save(out/(c['name']+'-difference.json'),dict(**row,difference=diff,wrong_GPRs=wrong,final_state=s,original_frame=f));return row


def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-runtime-blobs-relocated');p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output.resolve();assert out.is_dir(),'root-provided Q-to-G directory required'
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='actual74664 six optional range consumers and74A6C required BootArgs/two optionals execute sequentially on their own actualMMU/full438 recipient with active helper PAC and no blob content reads',expected='missing BootArgs strict94A44; nine explicit raw metadata pairs append9 and reach74D38; rawcount39 appends first optional then countfull pending retaining row40; ordered VA/PA/RAM including private stack/architecture/known state match independent C',reject='ancestor guest rerun, original output Frame/RAM/keys/tables to C, node globals from workspace fixture on actual main, blob contents invented, successful helper/diagnostic service, or mismatch',native_boot_admission=False,actual_main_continuity=False))
 items=[fixture(v)for v in ('missing-required-BootArgs','nine-present','count39-partial')];ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,items)
 assert load(ip)==items
 stages,parent=live.boot.replay_prefix(items[0],out);targets=[]
 for c in items:
  co=out/c['name'];co.mkdir(exist_ok=True);ip=co/'input.json.gz';tp=co/'target.json.gz'
  if not ip.exists():compressed(ip,c)
  if not tp.exists():
   _,_,src=bind(c);save(co/'source.json',src);compressed(tp,original(c,parent,co))
  t=load(tp);targets.append(t);print(dict(name=c['name'],words=t['instructions'],stop=hex(t['stop']),strict=t['strict']),flush=True)
 if a.targets_only:return
 co=out/a.reference_name;lib=build(co);rows=[]
 for c,t in zip(items,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c,stages,co))
  rows.append(compare(c,t,load(cp),co))
 result=dict(status='FAIL'if any(r['errors']for r in rows)else'PASS_SPTM_RUNTIME_BLOBS_RELOCATED',cases=rows,new_original_words=sum(r['new_original_words']for r in rows),reused_original_ancestor_words=24945+7289,old_passed_guest_scopes_reexecuted=0,C_independent_raw_ancestor=True,target_state_imported_into_C=False,successful_callee_services=0,actual_main_continuity=False)
 save(co/'checks.json',result);save(out/'checks.json',result);print(result)
 if result['status']=='FAIL':raise SystemExit(1)
if __name__=='__main__':main()
