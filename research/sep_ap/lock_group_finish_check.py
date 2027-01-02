"""Continue the already passed raw-group Frame; execute no old prefix again."""
import argparse
import json
from pathlib import Path
import send as s
import interrupt_lock as irq
import pipeline as p
import pipeline_check as oracle
import lock_group_finish as m
from lock_group_finish_target import B, build
from target import DEFAULT_KERNEL


def check(artifacts,q,kernel=DEFAULT_KERNEL):
 out=q/'sep-lock-group-finish';out.mkdir(exist_ok=True)
 assert not(out/'checks.json').exists(),'new continuation already retained'
 source=build(kernel,artifacts,out);library=m.build_readable(out/'lock_group_finish.so')
 saved,state,abi,frame=m.restore_original(q,source,artifacts);initial=s.snapshot(frame)
 code={int(w[0],16):bytes.fromhex(w[1]) for fn in source['functions'] for w in fn['words']}
 sites={int(w[0],16):(int.from_bytes(bytes.fromhex(w[1]),'little'),w[2])
  for fn in source['functions'] for w in fn['words'] if w[2] in ('pacibsp','autibsp','retab','mrs','casa','casl')}
 bus=irq.Bus(state);arch=p.Architecture(state,dict(sites),p.LAB_KEYS)
 engine=abi.Native(bus,arch,frame,out/'map/map.so');engine.run(oracle.RETURN)
 assert frame.error==1 and frame.pc==B+0x802b620,(s.snapshot(frame),bus.required,arch.required)
 need=bus.required;assert need['address']==B+0x7a92e04
 _,raw,_,raw_frame=m.restore_original(q,source,artifacts)
 count=oracle.original((raw,raw_frame),code,sites,frame,state)
 _,reference,_,_=m.restore_original(q,source,artifacts)
 result=m.readable(reference,int(initial['x'][0],16),int(initial['x'][20],16),int(initial['x'][22],16),library)
 assert result['status']==0 and result['required']==need,(result,need)
 persistent=lambda x:{a:v for a,v in x.memory.items() if not oracle.STACK<=a<oracle.STACK+oracle.STACK_SIZE}
 assert persistent(reference)==persistent(state),'C persistent RAM'
 assert oracle.ordered(reference,True)==oracle.ordered(state,True),'C ordered bytes'
 assert bytes(state.memory[0x660018+n] for n in range(6))==b'IOKit\0'
 row=dict(status='PASS',new_bound_words=source['word_count'],original_instructions=count,
  pc=hex(frame.pc),required=need,full_Frame_RAM_order_equal=True,C_persistent_RAM_order_equal=True,
  actual_name='IOKit',refcount=1,global_group_published=False,id_table_registered=False,
  old_group_prefix_rerun=False,old_mapping_inputs_rerun=False)
 s.save(out/'checkpoint.json.gz',frame,state,dict(check_result=row,initial_frame=initial,required=need,
  LAB='own retained raw-group method ABI continuation; allocator/global group not published',
  software_LAB_keys={k:list(map(hex,v)) for k,v in p.LAB_KEYS.items()},architecture=state.architecture,arch_events=state.arch_events))
 (out/'checks.json').write_text(json.dumps(row,indent=2)+'\n');print(json.dumps(row))


if __name__=='__main__':
 ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--artifacts',type=Path,required=True);ap.add_argument('--q',type=Path,required=True)
 check(**vars(ap.parse_args()))
