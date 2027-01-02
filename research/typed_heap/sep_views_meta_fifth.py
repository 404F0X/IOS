"""Parse the panic-buffer view on the same Bus while retaining the MetaClass Frame."""
import argparse,copy,ctypes as C,gzip,json
from pathlib import Path
import sep_views as v
import sep_views_check as check
s=v.s
PARSER_SP=v.SP-0x4000

def run(q):
    out=q/'sep-typed-views-meta'
    assert not(out/'fifth-checks.json').exists(),'new fifth input already saved'
    with gzip.open(out/'checkpoint.json.gz','rt')as f:saved=json.load(f)
    assert saved['LAB']=='same fresh typed-view Bus plus initial static MetaClass BSS ABI'
    recipient_keys={k:tuple(int(x,16)for x in pair)for k,pair in saved['software_LAB_keys'].items()}
    assert recipient_keys['IB']==v.KEYS['IB'] and 'DA'in recipient_keys
    source=json.loads((q/'sep-typed-views/source.json').read_text())
    state=s.State(source=source,trace=saved['trace'])
    for b in saved['memory']:
        a=int(b['address'],16);state.memory.update((a+j,x)for j,x in enumerate(bytes.fromhex(b['data_hex'])))
    pending_sp=int(saved['frame']['sp'],16)
    pending_stack_base=pending_sp&~0x7FFF
    pending_stack_end=pending_stack_base+0x8000
    pending_stack=bytes(state.memory[a]for a in range(pending_stack_base,pending_stack_end))
    # Independent function-entry ABI, with a different portion of already
    # allocated parser storage and no overlap with the pending native stack.
    assert v.STACK<=PARSER_SP-0x90<PARSER_SP<=v.STACK+0x8000
    assert PARSER_SP<=pending_stack_base or PARSER_SP-0x90>=pending_stack_end
    assert all(a in state.memory for a in range(PARSER_SP-0x90,PARSER_SP))
    view,name,flags,size=v.ASSOCIATED_VIEW
    declaration=source['associated_declarations'][0]
    assert int(declaration['address'],16)==view and declaration['flags']==flags and declaration['size']==size
    assert not any(view+j in state.memory for j in range(64))
    # This static declaration is admitted before its first ingestion, just
    # like the four prior views. No processed/zone/stats result is an input.
    v.put(state,view+0x28,4,flags);v.put(state,view+0x2c,4,size)
    artifacts=Path(__file__).resolve().parents[3]/'recovered-artifacts';abi=s.load_abi(artifacts)
    frame=abi.Frame();frame.x[:]=[0xABCD000000000000+j for j in range(31)]
    args=[1,view,view+64,v.COUNT,0,0];frame.x[:6]=args
    frame.x[30]=v.RETURN;frame.pc=v.COPY;frame.sp=PARSER_SP;frame.nzcv=9
    C.memset(C.addressof(frame.q),0xBC,C.sizeof(frame.q))
    initial=(copy.deepcopy(state),abi.Frame.from_buffer_copy(bytes(frame)));reference=copy.deepcopy(state)
    words=[w for f in source['functions']for w in f['words']]
    code={int(w[0],16):bytes.fromhex(w[1])for w in words}
    sites={int(w[0],16):(int.from_bytes(bytes.fromhex(w[1]),'little'),w[2])for w in words if w[2]in('pacibsp','retab')}
    bus=s.Bus(state);arch=s.Architecture(state,sites,recipient_keys)
    machine=abi.Native(bus,arch,frame,q/'sep-typed-views/map/map.so');machine.run(v.RETURN)
    assert not frame.error and frame.pc==v.RETURN
    count=check.original(initial,code,sites,frame,state)
    result=v.readable(reference,1,args,q/'sep-typed-views/sep_views.so')
    assert result==dict(status=1,required=None)
    assert check.persistent(reference)==check.persistent(state)and check.ordered(reference)==check.ordered(state)
    def value(a,n):return int.from_bytes(bytes(state.memory[a+j]for j in range(n)),'little')
    assert value(view+0x28,4)==0x8061 and value(view+0x2c,4)==0x02000028
    assert value(v.COUNT,8)==5 and value(v.SCRATCH+32,8)==view
    assert not any(view+j in state.memory for j in range(16))
    assert bytes(state.memory[a]for a in range(pending_stack_base,pending_stack_end))==pending_stack
    assert bytes(reference.memory[a]for a in range(pending_stack_base,pending_stack_end))==pending_stack
    report=dict(status='PASS',new_original_instructions=count,view=hex(view),flags='0x8061',size_and_index='0x02000028',
        scratch_count=5,same_Bus=True,paused_metaclass_frame_retained=saved['frame'],
        parser_stack_ABI=dict(initial_sp=hex(PARSER_SP),active_low=hex(PARSER_SP-0x90),
            allocated_low=hex(v.STACK),allocated_high=hex(v.STACK+0x8000)),
        pending_metaclass_stack_preserved=dict(low=hex(pending_stack_base),high=hex(pending_stack_end),
            pending_sp=hex(pending_sp),all_bytes_unchanged=True),
        complete_recipient_PAC_profile_retained=True,
        whole_Frame_RAM_ordered_accesses_equal=True,independent_C_persistent_RAM_ordered_accesses_equal=True,
        old_inputs_reexecuted=False,zone_statistics_or_allocation_produced=False)
    s.save(out/'fifth-checkpoint.json.gz',frame,state,dict(check=report,initial_frame=s.snapshot(initial[1]),
        LAB='same fresh typed-view Bus; fifth declaration on independent parser stack ABI; pending MetaClass Frame and stack preserved',
        paused_metaclass_frame=saved['frame'],software_LAB_keys=saved['software_LAB_keys']))
    (out/'fifth-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:x for k,x in report.items()if k!='paused_metaclass_frame_retained'},indent=2))
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--q',type=Path,required=True);run(**vars(p.parse_args()))
