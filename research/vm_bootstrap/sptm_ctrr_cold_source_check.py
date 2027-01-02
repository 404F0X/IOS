"""New original m1n1 masked-range handlers on one existing cold Source handle."""
from __future__ import annotations
import argparse,ctypes as C,json
from pathlib import Path
import sptm_entry_sprr_source as source

Q=source.Q;PIN=source.PIN

def save(path,value):
 path=Path(path);path.write_text(json.dumps(value,indent=2)+'\n',encoding='utf-8')

def build(out):
 """A new opt-in adapter; retain every historical source build unchanged."""
 out=Path(out);out.mkdir(parents=True,exist_ok=True)
 snapshot=out/'sptm_entry_sprr_source.py';raw=Path(source.__file__).read_bytes()
 if not snapshot.exists():snapshot.write_bytes(raw)
 assert snapshot.read_bytes()==raw,'changed adapter generator requires a new output version'
 for name in source.EXTRA:
  old=source.OUTPUT/'source'/name.replace('/','_');dest=out/'source'/name.replace('/','_')
  dest.parent.mkdir(exist_ok=True)
  if not dest.exists():dest.write_bytes(old.read_bytes())
  assert dest.read_bytes()==old.read_bytes(),('pinned auxiliary source changed',name)
 library=out/'source_adapter.so'
 if not library.exists():library=source.build(out,masked_ranges=True)
 return library

def check(out):
 out=Path(out);assert out.is_dir(),'Q-to-G result junction required'
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(
  hypothesis='the unmodified pinned VREG_MASKED/ALIAS macros mutate and read the same original CPU shadow that sprr_init_cpu initialized, including when the extension attaches to an already allocated old Source handle',
  expected='old command IDs/state shape stay unchanged; explicit enable only;12 EL1 writes/readbacks and14 available aliases agree with independent page-floor values;12 EL12 fields remain separate; one alias write changes its canonical slot on the same handle',
  reject='new CPU/bank created while attaching, Source state copied, Python ranges used as storage, macro body replaced by a handwritten mask, host/standardCPU confused with vendor shadow, default interface silently enables masked cases, or any expected field/slot mismatch',
  source_pin=PIN,native_context='unknown',new_guest_words=0,old_guest_scopes_reexecuted=0,old_tests_reexecuted=0))
 target=out/'source-original.json';checks=out/'checks.json'
 if target.exists():
  assert checks.exists(),'saved original exists: finish its offline comparison without reexecuting source'
  result=json.loads(checks.read_text());print(result);assert result['status']=='PASS_CTRR_COLD_SOURCE';return result
 library=build(out/'masked-v1');old_library=source.OUTPUT/'source_adapter.so'
 _,cases,_=source.masked_cases();names=source.CTRR_EL1_REGISTERS
 operands=[0x3000123fff,0x3000000001,0xfffffffffffffffd,0,
           0x123456789abcdef0,0x8000000000000fff,0x4000,0x7fffffffffffffff,
           0xfff,0x1000,0x300000c0de,0x1020304050607080]
 save(out/'inputs.json',dict(source_pin=PIN,cold_library=str(old_library),masked_extension=str(library),
  operands=dict(zip(names,operands)),source_dir=str(source.SOURCE_DIR),new_guest_words=0))
 registers=json.loads((source.SOURCE_DIR/'proxyclient_m1n1_apple_regs.json').read_text())
 encodings={r['name']:r['enc']for r in registers}
 evidence=dict(source_pin=PIN,cold_library=str(old_library),masked_extension=str(library),operations=[])
 # One object and one adapter_new allocation. The extension is passed this
 # very pointer and never invokes adapter_new or adapter_cold.
 with source.SourceSPRR(old_library,software_cold=True)as cpu:
  handle=cpu.handle;evidence['handle_at_cold_init']=handle;evidence['cold_state']=cpu.state()
  evidence['before_opt_in']=cpu.call('guest_masked',register=names[0],is_read=True)
  evidence['enable']=cpu.enable_masked(library)
  host=source.RuntimeArchInputs(provenance='explicit cold-source masked-case scope; no host operations admitted')
  evidence['initial_ranges']=cpu.range_state(host,include_aliases=True,include_el12=True)
  mapping=[]
  for row in cases:
   info=cpu.masked_info(row['name']);mapping.append(dict(row,**info,encoding=encodings[row['name']]))
  evidence['case_mapping']=mapping
  for name,value in zip(names,operands):
   result=cpu.call('guest_masked',host,register=name,value=value)
   info=cpu.masked_info(name)
   evidence['operations'].append(dict(name=name,operation='write',operand=value,result=result,
    handle_after=cpu.handle,actual_C_slot=info['shadow_address'],slot_value=C.c_uint64.from_address(info['shadow_address']).value))
  evidence['after_writes']=cpu.range_state(host,include_aliases=True,include_el12=True)
  alias='ACC_CTXR_D_UPR_EL2';alias_value=0xfedcba9876543abc
  info=cpu.masked_info(alias);result=cpu.call('guest_masked',host,register=alias,value=alias_value)
  evidence['alias_write']=dict(name=alias,operand=alias_value,result=result,handle_after=cpu.handle,
   actual_C_slot=info['shadow_address'],slot_value=C.c_uint64.from_address(info['shadow_address']).value)
  evidence['final_ranges']=cpu.range_state(host,include_aliases=True,include_el12=True)
  evidence['final_state']=cpu.state();evidence['handle_at_end']=cpu.handle;evidence['host_events']=host.events
  evidence['new_Source_objects']=1;evidence['extension_created_new_Source']=False
  # Preserve all actual source results before applying independent assertions.
  save(target,evidence)
 return compare(out,evidence)

def compare(out,t):
 errors=[];names=source.CTRR_EL1_REGISTERS
 operands={row['name']:row['operand']for row in t['operations']}
 expected={name:(value//4096)*4096 for name,value in operands.items()}
 case_by_name={row['name']:row for row in t['case_mapping']}
 if t['before_opt_in'].get('completed')or t['before_opt_in']['pending']['name']!='SOURCE_MASKED_CASES_NOT_ENABLED':errors.append('explicit opt-in')
 if t['cold_state']!=t['final_state']:errors.append('old default state/keys shape or unrelated fields changed')
 if t['handle_at_cold_init']!=t['handle_at_end']or t['enable']['handle']!=t['handle_at_end']:errors.append('handle continuity')
 if t['enable']['new_cpu_allocated']or t['extension_created_new_Source']or t['new_Source_objects']!=1:errors.append('new bank created')
 if t['host_events']:errors.append('masked cases requested unrelated host state')
 if not t['initial_ranges']['completed']or any(t['initial_ranges']['values'].values()):errors.append('original cold range slots')
 for row in t['operations']:
  info=row['result']['range_access'];name=row['name']
  if not row['result']['completed']or row['result']['events']:errors.append('original write '+name)
  if row['handle_after']!=t['handle_at_end']or info['handle']!=t['handle_at_end']:errors.append('write handle '+name)
  if row['slot_value']!=expected[name]:errors.append('actual C slot '+name)
 for label in('after_writes','final_ranges'):
  values=t[label]['values'];want=dict(expected)
  if label=='final_ranges':want['CTXR_D_UPR_EL1']=(t['alias_write']['operand']//4096)*4096
  if not t[label]['completed']:errors.append(label+' incomplete')
  for name,row in case_by_name.items():
   if name==row['shadow']and name.endswith('_EL12'):value=0
   else:value=want[row['shadow']]
   if values[name]!=value:errors.append(label+' '+name)
  if len(values)!=38:errors.append(label+' coverage')
 alias=t['alias_write'];canonical=case_by_name[alias['name']]['shadow']
 if not alias['result']['completed']or alias['slot_value']!=(alias['operand']//4096)*4096:errors.append('alias write handler')
 if case_by_name[alias['name']]['shadow_address']!=case_by_name[canonical]['shadow_address']:errors.append('alias actual C slot identity')
 if alias['handle_after']!=t['handle_at_end']:errors.append('alias handle')
 result=dict(status='FAIL'if errors else'PASS_CTRR_COLD_SOURCE',errors=errors,source_pin=PIN,
  same_Source_handle=t['handle_at_end'],Source_objects=1,extension_created_Source_objects=0,
  canonical_EL1_writes=12,canonical_EL1_readbacks=12,independent_EL12_slots=12,available_aliases=14,
  additional_alias_write=1,all_exposed_cases=38,host_operations=len(t['host_events']),old_state_shape_unchanged=True,
  original_macros=['VREG_MASKED','VREG_MASKED_ALIAS'],new_guest_words=0,old_tests_reexecuted=0,
  native_protection_bank='unknown',hardware_enforcement='unknown')
 save(Path(out)/'independent-expected.json',dict(expected_EL1=expected,case_mapping=t['case_mapping'],errors=errors))
 save(Path(out)/'checks.json',result);print(result);assert not errors,errors;return result

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-ctrr-cold-source');p.add_argument('--offline',action='store_true');a=p.parse_args()
 if a.offline:return compare(a.output,json.loads((a.output/'source-original.json').read_text()))
 return check(a.output)
if __name__=='__main__':main()
