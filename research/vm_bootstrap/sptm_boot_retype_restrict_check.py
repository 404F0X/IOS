"""Same-recipient87B68 ->87C30 ->8789C restricted type transition."""
from __future__ import annotations
import argparse,copy,ctypes as C,struct
from pathlib import Path
import sptm_boot_retype_relocated_check as retype
import sptm_boot_restrict_relocated_check as restrict
from vnode_reference_check import U,load,save,compressed
live=retype.live;Q=live.Q;HERE=Path(__file__).resolve().parent
Result=retype.Result;State=retype.State

def fixture():
 c=retype.fixture();B=live.fixups.base(c);dt=c['plan']['memory_map']['DeviceTree'][0];phys=c['fields']['phys_base'];virt=c['fields']['virt_base'];high=lambda a:(virt+a-phys)&live.M
 c['helper_abi']['x']['3']=1;c['retype_geometry']['new_kind']=1
 target_meta=c['retype_geometry']['metadata'];slot=c['permissions_geometry']['slots'][-1];table_index=(slot-phys)>>14;delta=c['retype_geometry']['index']-table_index;meta=target_meta-delta*16;raw=bytearray(b'\xa5'*16);raw[2]=8;struct.pack_into('<H',raw,8,2)
 c['helper_blocks'].append(dict(address=meta,data=raw.hex()));c['helper_ranges'] +=[[0x8789c,0x87b68],[0x8c08c,0x8c154]]
 c.update(name='retype-kind2-to-restricted1-same-recipient',restrict_geometry=dict(metadata=meta,metadata_VA=high(meta),reference=2,admit_atomic=True),restrict_known_mask=c['retype_known_mask'],atomic_domain=dict(admit=True,processing_elements=1,memory='Normal RAM',operation='actual LDADDH old halfword plus FFFF; serialized C Bus read/write',native_hardware_observation=False),joined_geometry=dict(target_metadata=target_meta,table_metadata=meta,PTE=slot,restrict_call=B+0x87c30,restrict_return=B+0x87c34,new_kind=1,restriction_selector='bit0 of 0x0048000002000002 >> new_kind; separate from phase bit100'),helper_input_scope='new raw87B68 ABI with original kind2 and restricted new kind1; shared594E0 metadata base supplies target page and PTE-page entries; same actualMMU/full438 recipient',native_boot_admission=False,actual_main_continuity=False)
 return c

def bind(c):return retype.bind(c)
def abi(c):return copy.deepcopy(c['helper_abi'])
def original(c,parent,out):return restrict.original(c,parent,out)
def build(out):return retype.build(out)

def reference(lib,c,stages,out):
 mainlib=live.fixups.build(out/'main');parentlib=live.fixups.mmu.build(out/'ancestor')
 def run(ctx):
  h=live.live_context(ctx,c,bind_fn=bind,extra_action=restrict.extra_action);r,s=retype.rawcall(lib,h);data=copy.deepcopy(live.finish(h,r));data['final_state']=live.fixups.main.image.vr.pl.serial(s);return data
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
 if t['pending']or own['calls']:errors.append('unexpected pending;87C30 must execute real helper')
 f=t['strict_before_frame']if t['status']in(1,2)else t['frame'];wrong=[n for n in range(31)if s['known_mask']>>n&1 and s['x'][n]!=f['x'][n]]
 if wrong:errors.append('known GPR '+str(wrong))
 if s['sp_known']and s['sp']!=f['sp']:errors.append('known SP')
 if s['nzcv_known']and s['nzcv']!=f['nzcv']:errors.append('known NZCV')
 if s['known_mask']>>4&1:errors.append('unknown X4 promoted')
 if f['q']!=t['initial_frame']['q']:errors.append('preserved SIMD')
 B=live.fixups.base(c)
 if r['changed']!=1 or r['new_kind']!=1 or r['permission_calls']or r['stop']!=B+0x8792c:errors.append('restricted transition boundary')
 if B+0x87c30 not in t['trace']or B+0x8789c not in t['trace']:errors.append('actual call-chain words')
 expected=[(B+0x87c60,1,'01'),(B+0x87908,8,'0000000000000000'),(B+0x87918,2,'0100')]
 writes=[]
 for pc,n,value in expected:
  matches=[a for a in t['accesses']if a[0]=='w'and a[1]==pc and a[3:]==[n,value]]
  if len(matches)!=1:errors.append('missing real store '+hex(pc))
  else:writes.append(matches[0])
 if len(writes)==3 and [t['accesses'].index(a)for a in writes]!=sorted(t['accesses'].index(a)for a in writes):errors.append('type/PTE/reference write order')
 row=dict(status='FAIL'if errors else'PASS_SPTM_BOOT_RETYPE_RESTRICT',errors=errors,new_original_words=t['instructions'],ordered_accesses=len(t['accesses']),PAuth_events=sum(e['kind']in(17,18)for e in t['architecture_events']),stop=hex(t['stop']),strict=t['strict'],known_mask=hex(s['known_mask']),metadata_PTE_reference_stores=writes,mutable_physical_bytes=sum(len(v['data'])//2 for v in t['overlays']),MMU_enabled=t['MMU_enabled'],high_VA_alias_installed=t['high_VA_alias_installed'],old_passed_guest_scopes_reexecuted=0,C_independent_raw_ancestor=True,target_state_imported_into_C=False,successful_callee_services=0,actual_main_continuity=False)
 save(out/'difference.json',dict(**row,difference=diff,wrong_GPRs=wrong,final_state=s,original_frame=f));save(out/'checks.json',row);return row

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-boot-retype-restrict');p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output.resolve();assert out.is_dir(),'G-backed result required'
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='new kind1 selects real restricted branch and executes87C30->8789C on the same87B68 recipient; metadata kind store precedes actual leaf clear and table-reference decrement',expected='kind2->1, PTE->0, table references2->1, strict8792C; all RAM/orderedVA-PA/keys/PAuth/knownCPU agree with independent C; inherited unknown X4 stays unknown',reject='87C30 successful service or imported child output, fake LDADDH/barrier, type selector confused with phase bit100, guest ancestor/old cases rerun',atomic_domain='explicit one-PE Normal RAM',native_boot_admission=False,actual_main_continuity=False))
 c=fixture();ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c
 stages,parent=live.boot.replay_prefix(c,out);tp=out/'target.json.gz'
 if not tp.exists():
  _,_,source=bind(c);save(out/'source.json',source);compressed(tp,original(c,parent,out))
 t=load(tp);print(dict(words=t['instructions'],stop=hex(t['stop']),strict=t['strict']),flush=True)
 if a.targets_only:return
 co=out/a.reference_name;lib=build(co);cp=co/'C.json.gz'
 if not cp.exists():compressed(cp,reference(lib,c,stages,co))
 result=compare(c,t,load(cp),co);save(out/'checks.json',result);print(result,flush=True)
 if result['errors']:raise SystemExit(1)
if __name__=='__main__':main()
