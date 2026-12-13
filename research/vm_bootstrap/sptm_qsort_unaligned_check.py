"""Complete misaligned4B/8B and odd9B qsort paths on independently produced RAM."""
from __future__ import annotations
import argparse,inspect,struct
from pathlib import Path
import sptm_qsort_scalar_groups_check as groups
from vnode_reference_check import load,save,compressed
scalar=groups.scalar;live=scalar.live
WATCH=(0x6d274,0x6d370,0x6d474,0x6d530,0x6d870,0x6db40,0x6db8c,0x6dbcc)

def fixtures():
 result=[]
 for width,offset,mode in((4,1,'byte'),(8,4,'word32'),(9,2,'byte')):
  c=groups.fixtures()[0 if width==4 else 1];g=c['qsort_geometry'];g['array']+=offset;g['array_PA']+=offset;g.update(row_bytes=width,alignment_offset=offset,expected_helper_mode=mode)
  keys=g['raw_pages'];raw=b''.join(struct.pack('<I',key)if width==4 else struct.pack('<II',key,0xd000+i)if width==8 else struct.pack('<IIB',key,0xd000+i,i^0xa5)for i,key in enumerate(keys))
  c['helper_blocks'][0].update(address=g['array_PA'],data=raw.hex());c['helper_abi']['x'].update({'0':g['array'],'2':width})
  c.update(name='raw'+str(width)+'B-offset'+str(offset)+'-'+mode,helper_input_scope='new raw misaligned'+str(width)+'B records, duplicate u32 keys at valid row+0; actual checked '+mode+' loops, complete sorting and return')
  result.append(c)
 return result

def build(out):
 lib=scalar.build(out)
 for source in(Path(__file__),Path(groups.__file__)):
  p=Path(out)/source.name
  if not p.exists():p.write_bytes(source.read_bytes())
  assert p.read_bytes()==source.read_bytes(),'changed checker requires new reference-name'
 return lib

# Reuse the frozen complete-state/physical-memory differential. These two
# finite fixture adaptations decode the additional nine-byte record and
# require the actual checked helper callsites instead of direct scalar arms.
text=inspect.getsource(groups.compare).replace('def compare(','def _compare(')
text=text.replace("'<I'if width==4 else'<II'","'<I'if width==4 else'<II'if width==8 else'<IIB'")
old="required=(0x6d2a8,0x6d560,0x6d3a4,0x6d4b0)if width==4 else(0x6d378,0x6d47c)"
assert old in text;text=text.replace(old,'required=(0x6d274,0x6d370,0x6d474,0x6d530)')
text=text.replace('PASS_SPTM_QSORT_SCALAR_GROUPS','PASS_SPTM_QSORT_UNALIGNED').replace('missing new scalar arm coverage','missing real checked helper callsite coverage')
ns=dict(vars(groups),ARMS=WATCH);exec(compile(text,__file__+':frozen-complete-differential','exec'),ns);complete_compare=ns['_compare']

def compare(c,t,g,out):
 row=complete_compare(c,t,g,out);B=live.fixups.base(c);geometry=c['qsort_geometry'];width=geometry['row_bytes'];start=geometry['array'];end=start+geometry['rows']*width;callback=c['raw_callback']['entry']
 modes={name:t['trace'].count(B+pc)for name,pc in(('word64',0x6db40),('word32',0x6db8c),('byte',0x6dbcc))};mode=geometry['expected_helper_mode']
 if not modes[mode]or any(count for name,count in modes.items()if name!=mode):row['errors'].append('unexpected checked helper loop mode')
 accesses=[a for a in t['accesses']if a[1]in(callback+4,callback+8)]
 valid=all(a[0]=='r'and a[3]==4 and start<=a[2]and a[2]+4<=end and(a[2]-start)%width==0 for a in accesses)
 if not valid or len(accesses)!=row['comparisons']*2:row['errors'].append('callback read outside each valid raw key')
 row.update(status='FAIL'if row['errors']else'PASS_SPTM_QSORT_UNALIGNED',alignment_offset=geometry['alignment_offset'],array_mod4=start%4,array_mod8=start%8,helper_mode=mode,retired_helper_beats=modes,callback_valid_key_reads=len(accesses),callback_only_reads_valid_fields=valid)
 save(out/'checks.json',row);return row

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=live.Q/'sptm-qsort-unaligned');p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output;assert out.is_dir(),'G-backed junction required'
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='new misaligned4B/8B and odd9B raw records execute actual checked byte/word loops through pivot/equal-side/crossing/group/insertion and return89098',expected='complete record multisets and key/tag/extra-byte associations; exact ordered VA-PA accesses/fullRAM/PAuth/knownCPU; callback reads only valid four-byte keys and fixture instructions separately counted',reject='semantic memswap, completed-array repair, target state/keys into C, successful callee services, old passed guest rerun',native_boot_admission=False))
 inputs=fixtures();ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,inputs)
 assert load(ip)==inputs;stages,parent=live.boot.replay_prefix(inputs[0],out);targets=[]
 for c in inputs:
  case=out/c['name'];case.mkdir(exist_ok=True);cp=case/'input.json.gz'
  if not cp.exists():compressed(cp,c)
  assert load(cp)==c;tp=case/'target.json.gz'
  if not tp.exists():
   _,_,source=scalar.bind(c);save(case/'source.json',source);compressed(tp,scalar.original(c,parent,case))
  t=load(tp);targets.append(t);print(dict(name=c['name'],words=t['instructions'],status=t['status'],stop=hex(t['stop']),strict=t['strict'],helper_beats={hex(off):t['trace'].count(live.fixups.base(c)+off)for off in(0x6db40,0x6db8c,0x6dbcc)}),flush=True)
 if a.targets_only:return
 co=out/a.reference_name;lib=build(co);rows=[]
 for c,t in zip(inputs,targets):
  case=co/c['name'];case.mkdir(exist_ok=True);cp=case/'C.json.gz'
  if not cp.exists():compressed(cp,scalar.reference(lib,c,stages,case))
  rows.append(compare(c,t,load(cp),case));print(rows[-1],flush=True)
 errors=[row['name']+': '+str(row['errors'])for row in rows if row['errors']]
 result=dict(status='FAIL'if errors else'PASS_SPTM_QSORT_UNALIGNED',errors=errors,cases=rows,new_original_SPTM_words=sum(row['new_original_SPTM_words']for row in rows),caller_owned_fixture_words=sum(row['caller_owned_fixture_words']for row in rows),successful_callee_services=0,old_guest_scopes_reexecuted=0,target_RAM_or_Frame_into_C=False,native_boot_admission=False)
 save(co/'checks.json',result);save(out/'checks.json',result);print(dict(status=result['status'],errors=errors,new_original_SPTM_words=result['new_original_SPTM_words'],caller_owned_fixture_words=result['caller_owned_fixture_words']),flush=True);assert not errors,result
if __name__=='__main__':main()
