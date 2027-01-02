"""Own source tables -> actual regions/qsort/phase, unchanged query node."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct
from pathlib import Path
import sptm_source_layout_tables_check as tables
import sptm_layout_regions_check as regions
import sptm_layout_sort_check as sort
import sptm_layout_switch_check as phase
from vnode_reference_check import Bus,Action,load,save,compressed
source=tables.source;live=tables.live;Q=tables.Q;HERE=tables.HERE
SOURCE=Q/'sptm-source-layout-tables';OLD_WORDS=303469

def fixture():
 c=copy.deepcopy(load(SOURCE/'input.json.gz'));assert c==tables.fixture();B=live.fixups.base(c)
 c['layout_abi']['ret']=B+0x893a4
 c['helper_ranges'] += [[0x89094,0x89098],[0x88618,0x88750]]+copy.deepcopy(sort.qsort.RANGES)+copy.deepcopy(phase.RANGES)
 c.update(region_PAuth_known=True,qsort_BLRAA_known=True,qsort_return_pc=B+0x89098,switch_atomic_domain=copy.deepcopy(phase.switch.ATOMIC_DOMAIN),
  regions_scope='same own-source metadata/root/table recipient; real89094 BL88618 and authenticated qsort, then actual phase query on unchanged raw BootKC-rs-only node',actual_same_main=False,native_boot_admission=False)
 return c

def readproof(c,parent,t,out):
 # Reuse the complete ordered proof algorithm, adapting only the receipt
 # label and the fact that tables' result has no redundant producer field.
 code=inspect.getsource(tables.readproof)
 code=code.replace("receipt=out/'source-layout-read-proof.json'","receipt=out/'tables-read-proof.json'")
 code=code.replace(";assert p==t['producer']",'')
 code=code.replace('PASS_COMPLETE_SOURCE_LAYOUT_ORDERED_READ_PROOF','PASS_COMPLETE_SOURCE_LAYOUT_TABLES_READ_PROOF')
 ns=dict(vars(tables));exec(compile(code,__file__+':complete-tables-read-proof','exec'),ns)
 return ns['readproof'](c,parent,t,out)

def context(out):
 c=fixture();t=load(SOURCE/'target.json.gz');B=live.fixups.base(c)
 assert not t['status']and t['stop']==B+0x89094 and t['instructions']==OLD_WORDS
 ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c
 stages,parent=live.boot.replay_prefix(c,out);readproof(c,parent,t,out)
 _,_,receipt=sort.qsort.bind(c);save(out/'source.json',receipt)
 return c,stages,parent,t

def original(c,parent,t,out):
 rp=out/'regions-target.json.gz';sp=out/'sort-target.json.gz'
 if not rp.exists():
  cc=copy.deepcopy(c);cc['layout_abi']['ret']=live.fixups.base(c)+0x89098
  # Bind the region producer first, retaining its genuine tail-call boundary.
  cc['helper_ranges']=copy.deepcopy(load(SOURCE/'input.json.gz')['helper_ranges'])+[[0x89094,0x89098],[0x88618,0x88750]]
  compressed(rp,regions.original(cc,parent,t,out))
 r=load(rp);assert r['status']==4 and r['stop']==live.fixups.base(c)+0x6d014
 if not sp.exists():
  cc=copy.deepcopy(c);cc['helper_abi']=copy.deepcopy(c['layout_abi'])
  compressed(sp,sort.qsort.original(cc,parent,out,resume=r))
 s=load(sp);assert not s['status']and s['stop']==live.fixups.base(c)+0x89098
 return phase.original(c,parent,s,out)

def reference(c,stages,out,*,continuation=None):
 out.mkdir(parents=True,exist_ok=True);slib=sort.build(out/'sort');plib=phase.switch.build(out/'phase');B=live.fixups.base(c)
 def run_phase(h):
  old=h['helper_bus'];old_action=old.action
  @Action
  def action(opaque,kind,pc,operand,value):
   if kind==11:return int(phase.switch.extra_action(kind,pc,operand,value,h))
   return old_action(opaque,kind,pc,operand,value)
  bus=Bus(old.opaque,old.read,old.physical,old.write,action);r=phase.switch.Result();s=phase.switch.State();entry=phase.switch.State.from_buffer_copy(h['layout_sort_state'])
  plib.vm_sptm_boot_switch_state_at_reference(C.byref(bus),B,B+0x89098,C.byref(entry),8,h['helper_invoke'],None,C.byref(r),C.byref(s))
  data=copy.deepcopy(live.finish(h,r));data.update(scope='source-layout-regions-phase',final_state=live.fixups.main.image.vr.pl.serial(s),sort_result=live.fixups.main.image.vr.pl.serial(h['layout_sort_result']))
  if continuation is not None:data['continuation']=continuation(dict(h,helper_bus=bus,switch_result=r,switch_state=s))
  return data
 return tables.reference(c,stages,out/'tables',continuation=sort.continuation(c,slib,next_step=run_phase))

def composed(g):return tables.composed(g)['continuation']['continuation']

def compare(c,t,g,out):
 own=composed(g);r=own['result'];s=own['final_state'];errors=list(own['errors']);diff={};B=live.fixups.base(c)
 for key in ('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
  if t[key]!=own[key]:
   errors.append(key);a,b=t[key],own[key]
   if isinstance(a,list)and key!='overlays':
    i=next((i for i,(x,y)in enumerate(zip(a,b))if x!=y),min(len(a),len(b)));diff[key]=dict(index=i,target=a[max(0,i-2):i+3],C=b[max(0,i-2):i+3],counts=[len(a),len(b)])
   else:diff[key]='different'
 if(t['status'],t['stop'],[a[:4]for a in t['strict']])!=(r['status'],r['stop'],[a[:4]for a in own['strict']]):errors.append('strict/stop')
 pending=r['pending'];expected=t['pending']
 if len(expected)!=1 or any(pending[k]!=expected[0][k]for k in ('pc','target','return_pc')):errors.append('pending call')
 elif any(pending['arguments'][i]!=expected[0]['arguments'][i]for i in range(8)if pending['defined_argument_mask']>>i&1):errors.append('pending arguments')
 if own['calls']!=[pending]:errors.append('diagnostic invocation')
 f=t['strict_before_frame']if t['status']in (1,2,3)else t['frame'];wrong=[i for i in range(31)if s['known_mask']>>i&1 and s['x'][i]!=f['x'][i]]
 if wrong:errors.append('known GPR '+str(wrong))
 if s['sp_known']and s['sp']!=f['sp']:errors.append('SP')
 if s['nzcv_known']and s['nzcv']!=f['nzcv']:errors.append('NZCV')
 beats=[a for a in own['accesses']if a[0]=='r'and a[1]==B+0x8864c];q=bytearray.fromhex(t['initial_frame']['q'])
 if len(beats)!=2 or any(a[3]!=8 for a in beats):errors.append('Q0 producer beats')
 else:q[:16]=b''.join(bytes.fromhex(a[4])for a in beats)
 if f['q']!=q.hex():errors.append('all actual SIMD')
 if r['phase_flags']!=0x173 or r['converted']or pending['pc']!=B+0x72904 or pending['target']!=B+0x94a44:errors.append('unchanged node missing-SPTM-ro boundary')
 start=live.fixups.pa(c,0xa5a60);raw=bytearray(48)
 for block in t['overlays']:
  data=bytes.fromhex(block['data']);lo=max(start,block['address']);hi=min(start+48,block['address']+len(data))
  if hi>lo:raw[lo-start:hi-start]=data[lo-block['address']:hi-block['address']]
 records=[list(struct.unpack_from('<QQII',raw,i*24))for i in range(2)]
 sr=own['sort_result']
 if sr['rows']!=2 or not sr['sort_calls']or [a[2]for a in records]!=[23,15]:errors.append('two real source regions / qsort')
 row=dict(status='FAIL'if errors else'PASS_SOURCE_LAYOUT_REGIONS_PHASE',errors=errors,new_original_words=t['instructions']-OLD_WORDS,total_scope_words=t['instructions'],old_guest_words_reexecuted=0,ordered_accesses=len(t['accesses']),mutable_physical_bytes=sum(len(a['data'])//2 for a in t['overlays']),PAuth_events=sum(e['kind']in (16,17,18,19,21,22,23)for e in t['architecture_events']),DC_ZVA=sum(e['kind']=='dc_zva'for e in t['architecture_events']),sort=sr,region_records=records,phase_flags=hex(r['phase_flags']),converted=r['converted'],stop=hex(t['stop']),strict=t['strict'],pending=pending,known_mask=hex(s['known_mask']),SP_known=bool(s['sp_known']),actual_same_main=False,native_boot_admission=False,target_state_imported_into_C=False,completed_regions_declared=False,query_node_changed=False)
 save(out/'difference.json',dict(errors=errors,differences=diff,wrong_GPRs=wrong,final_state=s,original_frame=f));save(out/'checks.json',row);return row

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-source-layout-regions');p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output;assert out.is_dir(),'G-backed result junction required'
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='the two own source descriptors become real regions, actual authenticated qsort returns, phase consumes the unchanged query node',expected='old303469 guest words only complete readproof; newactual BL88618/regions/qsort/phase target first, independent C ownrawfullchain agrees at first real strict boundary',reject='completed regions, hostsort, fabricatedproperty/query/global, targetstate into C or oldguest rerun',actual_same_main=False,native_boot_admission=False))
 c,stages,parent,t=context(out);tp=out/'target.json.gz'
 if not tp.exists():compressed(tp,original(c,parent,t,out))
 t=load(tp);print(dict(new_words=t['instructions']-OLD_WORDS,total_words=t['instructions'],stop=hex(t['stop']),strict=t['strict']),flush=True)
 if a.targets_only:return
 co=out/a.reference_name;co.mkdir(exist_ok=True);cp=co/'C.json.gz'
 if not cp.exists():compressed(cp,reference(c,stages,co))
 row=compare(c,t,load(cp),co);save(out/'checks.json',row);print(row,flush=True);assert not row['errors'],row
 for name in ('sptm_source_layout_regions_check.py','sptm_source_layout_regions_check.md'):
  dst=co/name
  if not dst.exists():dst.write_bytes((HERE/name).read_bytes())
  assert dst.read_bytes()==(HERE/name).read_bytes()
if __name__=='__main__':main()
