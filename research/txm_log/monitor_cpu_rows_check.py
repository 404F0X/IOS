"""Compare both AP recipients to their own original COPY, PE and topology ABIs."""
import struct
import tempfile

from cold_check import write
from monitor_session import Return,CurrentFields,BootRecipient,compile_session,execute,summary
from monitor_cpu_first import cold_seed
from monitor_cpu_rows_target import OUT,target_rows,code
import monitor_cpu_pe_target as pe
import monitor_cpu_args_check as arguments
from monitor_cpu_platform_check import Comparison


def checkpoint(image,cursor):
    return (bytes(image),cursor.visited,cursor.mask,tuple(cursor.physical_to_logical),
            tuple(cursor.maximum_aff0))


def compare(fn,name,seed,binding,public):
    platform=Comparison()
    origin,boot,raw,parser=pe.run('exit' if name=='handoff' else name,binding,capture_pe=platform.capture_pe)
    platform.capture_lookup(raw,parser,binding)
    stages,offsets,tail_words,tail_accesses=target_rows(raw,parser,binding,after_offsets=platform.capture_revision)
    ap=BootRecipient()
    seen=[]
    def observe(_,image,cursor):
        seen.append(checkpoint(image.contents,cursor.contents))
    state,*_=execute(fn,name,tail=Return(),ap=ap,current_fields=CurrentFields(),
                     capture_state=True,cpu_seed=seed,project_rows=True,observe_row=observe,
                     observe_pe=platform.observe)
    assert not state.failed and state.attempted&2097152, (
        name,state.failed,state.attempted,state.platform.summary(),state.revision.status)
    platform_result=platform.compare(state)
    first,rows=state.first_cpu,state.cpu_rows
    assert boot==bytes(ap.boot) and all(ap.boot_written)
    assert origin['cpus_offset']==state.inventory.cpus-state.inventory.tree
    assert origin['tree_capacity']==state.origin.tree_capacity
    assert origin['serialized_bytes']==state.inventory.tree_bytes
    parsed=arguments.compare(public,boot[0x6c:0x46c].split(b'\0',1)[0])
    assert bytes(first.arguments)==bytes(parsed)
    assert origin['full_mask'] and parsed.mask==(1<<64)-1 and not parsed.mask_present
    assert parsed.limit==origin['cpu_limit']==rows.cursor.cpu_limit==10 and not parsed.limit_present
    assert origin['command_bytes']==parsed.command_bytes
    assert first.registration_pending and not rows.status and rows.cursor.done
    assert bytes(first.output)==seen[0][0] and first.visited==1
    assert len(seen)==9 and rows.cursor.visited==rows.cursor.children==state.inventory.completed==10
    assert rows.cursor.cursor==first.subtree_bytes
    assert all(d.state==b'waiting' and not d.online_state for d in state.declarations)
    seen.append(checkpoint(rows.output,rows.cursor))
    for index,(sample,target) in enumerate(zip(seen,stages,strict=True)):
        expected=tuple(target[key] for key in ('topology','visited','mask','mapping','maximum'))
        assert sample==expected,(name,target['label'],[i for i in range(5) if sample[i]!=expected[i]])
        if target['physical'] is not None:
            logical,physical=struct.unpack_from('<II',sample[0],index*0x78)
            assert logical==index and physical==target['physical']==state.declarations[index].reg
    assert bytes(rows.output.cpus[9*0x78:])==bytes(seed.cpus[9*0x78:])
    assert bytes(rows.offsets)==offsets and rows.affine_slots==9
    summary_row=summary(name,state)['xnu_ordinary_rows']
    assert summary_row['produced']==9 and summary_row['cluster_cpu_counts']==[6,3]
    assert not summary_row['boot_cpu_selected'] and not summary_row['boot_cluster_selected']
    return dict(phase=name,original=origin,ap_platform=platform_result,
                boot_copy_bytes_equal=len(boot),public_arguments_equal=True,
                row_and_tail_words=sum(s['words'] for s in stages[1:])+tail_words,
                row_and_tail_accesses=sum(s['accesses'] for s in stages[1:])+tail_accesses,
                checkpoints=len(seen),topology_bytes_per_checkpoint=1456,
                config_and_cursor_equal=True,offset_bytes_equal=16,last_slot_unchanged=True,
                last_declared_reg=state.declarations[9].reg,**summary_row)


if __name__=='__main__':
    binding=code()
    seed=cold_seed()
    before=bytes(seed)
    with tempfile.TemporaryDirectory() as tmp:
        fn=compile_session(tmp)
        public=arguments.build(tmp)
        cases=[compare(fn,name,seed,binding,public) for name in ('constructor','handoff')]
    assert bytes(seed)==before
    report=dict(status='PASS_MONITOR_AP_PLATFORM_REVISION',cases=cases,parser_returned=False,
                scope='AP platform, lookup, separate ordinary rows, offsets and revision. Online set unknown.')
    OUT.mkdir(parents=True,exist_ok=True)
    write(OUT/'ap-platform-revision.json',report)
    print(report['status'],[case['ap_platform'] for case in cases],flush=True)
