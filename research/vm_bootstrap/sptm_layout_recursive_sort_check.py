"""Real layout call -> region producer -> recursive qsort on one Bus."""
from __future__ import annotations
import copy,ctypes as C,struct,argparse
from pathlib import Path
import sptm_layout_sort_check as wrapper
import sptm_boot_regions_relocated_check as regions
import sptm_qsort_large_relocated_check as large
from vnode_reference_check import U,load,save,compressed
live=large.live;Q=live.Q;State=wrapper.State
PAGES=[5,18,2,15,9,20,1,12,4,17,7,14,3,19,6,11,8,16,10,13]
def fixture():
 c=regions.fixture();B=live.fixups.base(c);phys=c['fields']['phys_base'];virt=c['fields']['virt_base'];high=lambda a:(virt+a-phys)&live.M
 first=c['plan']['allocation_abi']['guest_base']+0x600000
 rows=[(first+i*0x100000,high(first+i*0x100000),n)for i,n in enumerate(PAGES)]
 desc=bytearray(b'\xa5'*(40*len(rows)));raw=bytearray(b'\xa5'*(24*len(rows)))
 for i,(pa,va,n)in enumerate(rows):
  struct.pack_into('<QQQQIB',desc,40*i,B+0x69e4,11,pa,va,n,0x20);struct.pack_into('<I',raw,24*i+20,0xb000+i)
 changes={live.fixups.pa(c,0xa5410):struct.pack('<I',len(rows)),live.fixups.pa(c,0xa5418):desc,live.fixups.pa(c,0xa5a60):raw}
 for block in c['helper_blocks']:
  if block['address']in changes:block['data']=bytes(changes[block['address']]).hex()
 c['helper_abi']['entry']=B+0x89094;c['helper_abi']['ret']=B+0x89098
 c['helper_ranges']+=[[0x89094,0x89098]]+copy.deepcopy(large.RANGES)
 c.update(name='layout-twenty-produced-regions-recursive-sort',qsort_BLRAA_known=True,qsort_return_pc=B+0x89098,native_boot_admission=False,actual_main_continuity=False)
 c['region_geometry']['rows']=[list(r)for r in rows]
 c['helper_input_scope']='explicit raw twenty descriptor ABI at actual89094 BL; regions and signed comparator produced by88618 on same Bus, then genuine recursive sort; no raw completed region inventory'
 return c

def original(c,parent,out):
 # The actual BL and complete region producer run once; its pending tail
 # resumes on that same original recipient, with no declaration at the join.
 pp=out/'regions-target.json.gz'
 if not pp.exists():
  cc=copy.deepcopy(c);cc['helper_ranges']=[[0x89094,0x89098],[0x88618,0x88750]]
  compressed(pp,regions.original(cc,parent,out))
 t=load(pp);assert t['status']==4 and t['stop']==live.fixups.base(c)+0x6d014
 return large.original(c,parent,out,resume=t)

def reference(lib,c,stages,out):
 mainlib=live.fixups.build(out/'main');ancestor=live.fixups.mmu.build(out/'ancestor')
 def run(ctx):
  h=live.live_context(ctx,c,bind_fn=large.bind,extra_action=large.extra_action);f=h['helper_frame'];state=State((U*31)(*f['x']),h['helper_defined_mask'],f['sp'],f['nzcv'],1,1);r=wrapper.Result();s=State()
  lib.vm_sptm_boot_layout_sort_state_at_reference(C.byref(h['helper_bus']),live.fixups.base(c),f['pc'],C.byref(state),8,h['helper_invoke'],None,C.byref(r),C.byref(s))
  data=copy.deepcopy(live.finish(h,r));data['final_state']=live.fixups.main.image.vr.pl.serial(s);return data
 return live.fixups.reference(mainlib,c,stages[0],stages[2],ancestor,continuation=run)

def compare(c,t,g,out):
 own=g['continuation']['continuation'];r=own['result'];s=own['final_state'];errors=list(own['errors']);diff={}
 for key in ('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
  if t[key]!=own[key]:
   errors.append(key)
   if isinstance(t[key],list):
    j=next((j for j,(a,b)in enumerate(zip(t[key],own[key]))if a!=b),min(len(t[key]),len(own[key])));diff[key]=dict(index=j,counts=[len(t[key]),len(own[key])],target=t[key][max(0,j-1):j+3],C=own[key][max(0,j-1):j+3])
 B=live.fixups.base(c)
 if t['status']or r['status']or t['stop']!=B+0x89098 or r['stop']!=B+0x89098 or t['strict']or own['strict']or t['pending']or own['calls']:errors.append('actual return boundary')
 f=t['frame'];wrong=[i for i in range(31)if s['known_mask']>>i&1 and s['x'][i]!=f['x'][i]]
 if wrong:errors.append('known GPR '+str(wrong))
 if s['sp_known']and s['sp']!=f['sp']:errors.append('SP')
 if s['nzcv_known']and s['nzcv']!=f['nzcv']:errors.append('NZCV')
 # Actual8864C LDR Q0 consumes these two own-C Bus beats. Other Qs
 # retain the declared input; qsort's scalar closure changes none of them.
 beats=[a for a in own['accesses']if a[0]=='r'and a[1]==B+0x8864c]
 if len(beats)!=2 or any(a[3]!=8 for a in beats):errors.append('Q0 producer reads')
 expected_q=bytearray.fromhex(c['helper_abi']['q'])
 if len(beats)==2:expected_q[:16]=b''.join(bytes.fromhex(a[4])for a in beats)
 if f['q']!=expected_q.hex():errors.append('actual SIMD state')
 if r['rows']!=20 or r['sort_calls']<2:errors.append('regions or recursion')
 data=bytearray(24*20);start=live.fixups.pa(c,0xa5a60)
 for block in t['overlays']:
  raw=bytes.fromhex(block['data']);lo=max(start,block['address']);hi=min(start+len(data),block['address']+len(raw))
  if hi>lo:data[lo-start:hi-start]=raw[lo-block['address']:hi-block['address']]
 records=[struct.unpack_from('<QQII',data,i*24)for i in range(20)]
 expected=sorted([(*row,0xb000+i)for i,row in enumerate(c['region_geometry']['rows'])],key=lambda row:row[2],reverse=True)
 if records!=expected:errors.append('complete produced region records')
 row=dict(status='FAIL'if errors else'PASS_LAYOUT_PRODUCED_REGIONS_RECURSIVE_SORT',errors=errors,new_original_words=t['instructions'],ordered_accesses=len(t['accesses']),PAuth_events=sum(e['kind']in(17,18,21,22,23)for e in t['architecture_events']),mutable_physical_bytes=sum(len(b['data'])//2 for b in t['overlays']),rows=r['rows'],sort_calls=r['sort_calls'],comparisons=r['comparisons'],swaps=r['swaps'],stop=hex(t['stop']),same_live_Bus=True,completed_regions_declared=False,signed_comparator_imported=False,old_guest_words_reexecuted=0,native_boot_admission=False,actual_main_continuity=False)
 save(out/'difference.json',dict(**row,difference=diff,final_state=s,original_frame=f));return row

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-layout-recursive-sort');p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output.resolve();assert out.is_dir(),'G-backed output required'
 c=fixture();ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='actual89094 BL produces twenty regions then recursive qsort returns89098 with same Bus and signed comparator',expected='all accesses/VA-PA/PAuth/fullRAM/knownCPU and complete record associations match',reject='raw completed region inventory, comparator re-signing at join, semantic sort, target state in C, old guest rerun',native_boot_admission=False))
 stages,parent=live.boot.replay_prefix(c,out);tp=out/'target.json.gz'
 if not tp.exists():
  _,_,src=large.bind(c);save(out/'source.json',src);compressed(tp,original(c,parent,out))
 t=load(tp);print(dict(words=t['instructions'],stop=hex(t['stop']),strict=t['strict']),flush=True)
 if a.targets_only:return
 co=out/a.reference_name;co.mkdir(exist_ok=True);lib=wrapper.build(co/'sort');cp=co/'C.json.gz'
 if not cp.exists():compressed(cp,reference(lib,c,stages,co))
 row=compare(c,t,load(cp),co);save(co/'checks.json',row);save(out/'checks.json',row);print(row,flush=True);assert not row['errors'],row
if __name__=='__main__':main()
