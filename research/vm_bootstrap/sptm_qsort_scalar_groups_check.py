"""New raw4B/8B duplicate-key ABIs cover actual scalar pivot/crossing/groups."""
from __future__ import annotations
import argparse,struct
from pathlib import Path
import sptm_qsort_scalar_check as scalar
from vnode_reference_check import load,save,compressed
live=scalar.live
ARMS=(0x6d2a8,0x6d560,0x6d378,0x6d47c,0x6d3a4,0x6d4b0)

def fixtures():
 keys=[5,5,9,1,5,8,2,5,7,3,5,6,4,5,0,9,5,1,8,5,2,7,5,6]
 result=[]
 for width in(4,8):
  c=scalar.fixture();g=c['qsort_geometry'];g.update(rows=len(keys),row_bytes=width,raw_pages=keys)
  raw=b''.join(struct.pack('<I',key)if width==4 else struct.pack('<II',key,0xc000+i)for i,key in enumerate(keys))
  c['helper_blocks'][0]['data']=raw.hex();c['helper_abi']['x'].update({'1':len(keys),'2':width})
  c.update(name='raw'+str(width)+'B-duplicate-side-groups',helper_input_scope='new raw'+str(width)+'B duplicate-key records, own raw comparator and actual PACIA; complete direct scalar side-group/pivot/crossing path')
  result.append(c)
 return result

def build(out):
 lib=scalar.build(out);p=Path(out)/Path(__file__).name
 if not p.exists():p.write_bytes(Path(__file__).read_bytes())
 assert p.read_bytes()==Path(__file__).read_bytes(),'changed checker requires new reference-name'
 return lib

def compare(c,t,g,out):
 own=g['continuation']['continuation'];r=own['result'];s=own['final_state'];errors=list(own['errors']);difference={};B=live.fixups.base(c);callback=c['raw_callback']['entry']
 for key in('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
  if t[key]!=own[key]:
   errors.append(key);a,b=t[key],own[key]
   if isinstance(a,list)and key!='overlays':
    i=next((i for i,(x,y)in enumerate(zip(a,b))if x!=y),min(len(a),len(b)));difference[key]=dict(index=i,original=a[max(0,i-2):i+4],C=b[max(0,i-2):i+4],counts=[len(a),len(b)])
   else:difference[key]='different'
 if not(t['status']==r['status']==0 and t['stop']==r['stop']==c['qsort_return_pc']and r['returned']and not r['pending']['target']and not t['strict']and not own['strict']):errors.append('actual duplicate-key qsort return')
 f=t['frame'];wrong=[i for i in range(31)if s['known_mask']>>i&1 and s['x'][i]!=f['x'][i]]
 if wrong:errors.append('known GPR '+str(wrong))
 if s['sp_known']and s['sp']!=f['sp']:errors.append('SP')
 if s['nzcv_known']and s['nzcv']!=f['nzcv']:errors.append('NZCV')
 if f['q']!=t['initial_frame']['q']:errors.append('preserved SIMD')
 if own['calls']:errors.append('unexpected successful callee service')
 signatures=[e for e in own['architecture_events']if e['kind']==21]
 if len(signatures)!=1 or signatures[0]['operand']!=callback or signatures[0]['value']==callback:errors.append('own actual PACIA producer')
 if any(e['value']!=callback for e in own['architecture_events']if e['kind']==23):errors.append('authenticated raw callback target')
 start=c['qsort_geometry']['array_PA'];initial=bytes.fromhex(c['helper_blocks'][0]['data']);raw=bytearray(initial);width=c['qsort_geometry']['row_bytes']
 for block in t['overlays']:
  data=bytes.fromhex(block['data']);lo=max(start,block['address']);hi=min(start+len(raw),block['address']+len(data))
  if hi>lo:raw[lo-start:hi-start]=data[lo-block['address']:hi-block['address']]
 rows=[tuple(struct.unpack('<I'if width==4 else'<II',raw[i:i+width]))for i in range(0,len(raw),width)]
 if[row[0]for row in rows]!=sorted(c['qsort_geometry']['raw_pages'],reverse=True):errors.append('descending duplicate keys')
 conserved=sorted(initial[i:i+width]for i in range(0,len(initial),width))==sorted(bytes(raw[i:i+width])for i in range(0,len(raw),width))
 if not conserved:errors.append('complete record multiset changed')
 retired={hex(off):t['trace'].count(B+off)for off in ARMS}
 required=(0x6d2a8,0x6d560,0x6d3a4,0x6d4b0)if width==4 else(0x6d378,0x6d47c)
 if not all(retired[hex(off)]for off in required):errors.append('missing new scalar arm coverage')
 callback_words=sum(callback<=pc<callback+32 for pc in t['trace'])
 row=dict(name=c['name'],status='FAIL'if errors else'PASS_SPTM_QSORT_SCALAR_GROUPS',errors=errors,row_bytes=width,rows=len(rows),total_original_words=t['instructions'],new_original_SPTM_words=t['instructions']-callback_words,caller_owned_fixture_words=callback_words,caller_owned_fixture_static_words=8,pointer_producer_SPTM_words=1,ordered_accesses=len(t['accesses']),PAuth_events=len(t['architecture_events']),mutable_physical_bytes=sum(len(b['data'])//2 for b in t['overlays']),comparisons=r['comparisons'],swaps=r['swaps'],sort_calls=r['sort_calls'],retired_scalar_arms=retired,retired_group_swaps={hex(off):t['trace'].count(B+off)for off in(0x6d5fc,0x6d650,0x6db40,0x6db8c)},known_mask=hex(s['known_mask']),stop=hex(t['stop']),returned=r['returned'],strict=t['strict'],pending=r['pending'],final_rows=rows,complete_record_multiset_preserved=conserved,successful_callee_services=0,old_guest_scopes_reexecuted=0,target_RAM_or_Frame_into_C=False,native_boot_admission=False)
 save(out/'difference.json',dict(difference=difference,wrong_GPR=wrong,original_frame=f,final_state=s));save(out/'checks.json',row);return row

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=live.Q/'sptm-qsort-scalar-groups');p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output;assert out.is_dir(),'G-backed junction required'
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='new raw4B/8B duplicate records execute direct32 pivot/crossing and all four scalar equal-key side-group arms, including real group swaps and return',expected='all six new arms retire; descending keys and complete record multisets; exact accesses/VA-PA/fullRAM/PAuth/knownCPU; callback fixture words separately counted',reject='semantic memswap, completed-fixture repair, target state/keys into C, callee services, old passed guest rerun',native_boot_admission=False))
 inputs=fixtures();ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,inputs)
 assert load(ip)==inputs;stages,parent=live.boot.replay_prefix(inputs[0],out);targets=[]
 for c in inputs:
  co=out/c['name'];co.mkdir(exist_ok=True);cp=co/'input.json.gz'
  if not cp.exists():compressed(cp,c)
  assert load(cp)==c;tp=co/'target.json.gz'
  if not tp.exists():
   _,_,source=scalar.bind(c);save(co/'source.json',source);compressed(tp,scalar.original(c,parent,co))
  t=load(tp);targets.append(t);print(dict(name=c['name'],words=t['instructions'],status=t['status'],stop=hex(t['stop']),strict=t['strict'],arm_counts={hex(off):t['trace'].count(live.fixups.base(c)+off)for off in ARMS}),flush=True)
 if a.targets_only:return
 co=out/a.reference_name;lib=build(co);rows=[]
 for c,t in zip(inputs,targets):
  case=co/c['name'];case.mkdir(exist_ok=True);cp=case/'C.json.gz'
  if not cp.exists():compressed(cp,scalar.reference(lib,c,stages,case))
  rows.append(compare(c,t,load(cp),case));print(rows[-1],flush=True)
 counts={hex(off):sum(row['retired_scalar_arms'][hex(off)]for row in rows)for off in ARMS};errors=[row['name']+': '+str(row['errors'])for row in rows if row['errors']]
 if not all(counts.values()):errors.append('aggregate new arm coverage')
 result=dict(status='FAIL'if errors else'PASS_SPTM_QSORT_SCALAR_GROUPS',errors=errors,cases=rows,retired_new_scalar_arms=counts,new_original_SPTM_words=sum(row['new_original_SPTM_words']for row in rows),caller_owned_fixture_words=sum(row['caller_owned_fixture_words']for row in rows),successful_callee_services=0,old_guest_scopes_reexecuted=0,target_RAM_or_Frame_into_C=False,native_boot_admission=False)
 save(co/'checks.json',result);save(out/'checks.json',result);print(dict(status=result['status'],errors=errors,retired_new_scalar_arms=counts),flush=True);assert not errors,result
if __name__=='__main__':main()
