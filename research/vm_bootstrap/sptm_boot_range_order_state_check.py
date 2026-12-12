"""Successful relocated range/order state from an explicit raw control."""
from __future__ import annotations
import argparse,copy,ctypes as C,struct
from pathlib import Path
import sptm_boot_range_order_relocated_check as prior
from vnode_reference_check import U,Bus,Invoke,load,save,compressed
live=prior.live;workspace=prior.workspace;HERE=prior.HERE;Q=prior.Q;Result=prior.Result
class State(C.Structure):
 _fields_=[('x',U*31)]+[(n,U)for n in ('sp','pc','known_mask')]

def fixture():
 c=prior.cases()[1];props=prior.old.image.queries.plan_properties(c['plan']);M=(1<<64)-1
 props.update({'AuxKC-ro':struct.pack('<QQ',M,M),'AuxKC-rx':struct.pack('<QQ',M,M)})
 pa,n=c['plan']['memory_map']['TrustCache'];allocation=(n+0x3fff)&~0x3fff;assert(n,allocation)==(0xf600,0x10000)
 props['TrustCache']=struct.pack('<QQ',pa,allocation)
 node=workspace.old.debug.adt.encode_node(props);c['range_blocks'][0]['data']=node.hex();c['range_blocks'][1]['data']=struct.pack('<QQ',c['workspace_geometry']['node'],len(node)).hex()
 c.update(name='software-disabled-AuxKC-allocation-TrustCache-success-state',range_input_known_mask=(1<<31)-1,
  explicit_software_controls={'AuxKC-ro':[M,M],'AuxKC-rx':[M,M],'TrustCache':[pa,allocation]},
  source_TrustCache_pair=[pa,n],control_scope='raw73914 function ABI after independently produced MMU/full438/workspace; software control values are not source-loader defaults',native_boot_admission=False)
 return c

def build(out):
 lib=prior.build(out)
 lib.vm_sptm_boot_range_order_state_at_reference.argtypes=[C.POINTER(Bus),U,U,C.POINTER(U),U,U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(State),C.POINTER(Result)]
 lib.vm_sptm_boot_range_order_state_at_reference.restype=C.c_int
 return lib

def reference(lib,c,stages,out):
 states=[]
 def call(h):
  f=h['helper_frame'];wr=workspace.Result();base=live.fixups.base(c)
  lib.vm_sptm_boot_workspace_at_reference(C.byref(h['helper_bus']),base,f['pc'],(U*31)(*f['x']),f['sp'],c['helper_abi']['ret'],8,h['helper_invoke'],None,C.byref(wr))
  assert not wr.status and wr.stop==base+0x73914
  rc=prior.range_case(c);live.declare_raw(h['reader'],rc);frame=live.caller_frame(rc,f['x'],f['sp'],f['nzcv'],f['q'])
  for n in ('helper_accesses','helper_translated','helper_strict','helper_events','helper_calls','helper_errors'):h[n].clear()
  r=Result();state=State()
  lib.vm_sptm_boot_range_order_state_at_reference(C.byref(h['helper_bus']),base,frame['pc'],(U*31)(*frame['x']),c['range_input_known_mask'],frame['sp'],rc['helper_abi']['ret'],8,h['helper_invoke'],None,C.byref(state),C.byref(r))
  states.append(live.fixups.main.image.vr.pl.serial(state));return r
 result=live.reference(lib,c,stages,out,call=call,extra_action=workspace.mmu_extra_action)
 assert len(states)==1;result['continuation']['continuation']['range_state']=states[0];return result

def compare(c,t,g,out):
 own=g['continuation']['continuation'];r=own['result'];state=own['range_state'];errors=list(own['errors']);diff={}
 for key in ('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
  if t[key]!=own[key]:
   errors.append(key)
   if key=='overlays':diff[key]='complete mutable physical RAM differs'
   elif isinstance(t[key],list):
    j=next((j for j,(a,b)in enumerate(zip(t[key],own[key]))if a!=b),min(len(t[key]),len(own[key])));diff[key]=dict(index=j,original=t[key][max(0,j-2):j+4],C=own[key][max(0,j-2):j+4],counts=[len(t[key]),len(own[key])])
   else:diff[key]=[t[key],own[key]]
 if(t['status'],t['stop'],t['strict'])!=(r['status'],r['stop'],own['strict']):errors.append('strict/stop')
 if t['pending']or own['calls']:errors.append('unexpected service/callee')
 if(r['checked'],r['skipped'],r['order_index'],r['stop'],r['returned'])!=(14,2,16,live.fixups.base(c)+0x73b4c,0):errors.append('actual success guard/completion')
 expected=sum(1<<j for j in range(19,30))
 if state['known_mask']!=expected:errors.append('precise continuation known mask')
 bad=[j for j in range(31)if state['known_mask']>>j&1 and state['x'][j]!=t['frame']['x'][j]]
 if bad:errors.append('defined continuation GPRs '+str(bad))
 if(state['sp'],state['pc'])!=(t['frame']['sp'],t['frame']['pc']):errors.append('continuation SP/PC')
 row=dict(status='FAIL'if errors else'PASS_SPTM_RANGE_ORDER_CONTINUATION_STATE',errors=errors,new_original_words=t['newly_executed_words'],ordered_accesses=len(t['accesses']),actual_PAuth_events=len(t['architecture_events']),all_mutable_physical_bytes=sum(len(s['data'])//2 for s in t['overlays']),defined_GPRs=[j for j in range(31)if state['known_mask']>>j&1],state=state,stop=hex(t['stop']),strict=t['strict'],actual_main_caller_continuity=False,native_boot_admission=False,old_guest_scopes_reexecuted=0,full_NZCV_SIMD_compared=False,C_independent_raw_MMUPAuthFull438Workspace=True)
 save(out/'difference.json',dict(**row,difference=diff,C_result=r,original_frame=t['frame']));save(out/'checks.json',row);return row

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-boot-range-order-state');p.add_argument('--reference-name',default='C-state-v1');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output;assert out.is_dir()
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='actual successful73914 range/order loop with explicit disabledAux/allocationTrustCache controls produces accurate preserved/loop registers for73B4C image continuation',expected='one new original scope first, C independently rebuilds MMU/full438/workspace and matches every ordered access/VA-PA/private stack/PAuth/allRAM plus precisely known x19..29/SP/PC',reject='source21/A00 old cases rerun, sentinel/roundedTC as source default, guards bypassed, raw static pointers or original outputs supplied to C, volatile outputs declared known',native_boot_admission=False))
 c=fixture();ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c
 stages,parent=live.boot.replay_prefix(c,out);parent=prior.replay_workspace(c,parent,out);tp=out/'target.json.gz'
 if not tp.exists():
  _,_,receipt=prior.bind(c);save(out/'source.json',receipt);compressed(tp,prior.original(c,parent,out))
 t=load(tp);print(dict(words=t['newly_executed_words'],stop=hex(t['stop']),strict=t['strict']),flush=True)
 if a.targets_only:return
 co=out/a.reference_name;lib=build(co);cp=co/'C.json.gz'
 if not cp.exists():compressed(cp,reference(lib,c,stages,co))
 result=compare(c,t,load(cp),co);save(out/'checks.json',result);print(result,flush=True);assert not result['errors'],result
if __name__=='__main__':main()
