"""Match the AP first-row output against the retained original parser snapshot."""
import tempfile

from cold_check import handoff,write
from monitor_session import Return,CurrentFields,BootRecipient,compile_session,execute,summary
from monitor_cpu_first import saved,declarations,cold_seed


def compare(fn,name,seed,target):
    ap=BootRecipient()
    state,_,_,_=execute(fn,name,tail=Return(),ap=ap,current_fields=CurrentFields(),
                        capture_state=True,cpu_seed=seed)
    assert state.failed==0 and state.attempted&1048576, (name,state.failed,state.attempted)
    first=state.first_cpu
    assert not first.status and first.registration_pending
    assert bytes(first.output)==bytes(declarations(target)), 'first topology recipient differs'
    assert first.physical==target['frame']['x'][0]
    assert first.visited==1 and first.subtree_bytes==state.inventory.cpus_end-state.inventory.cpus
    assert not first.boot_cpu_selected and not first.boot_cluster_selected
    row=state.declarations[0]
    assert row.reg==first.physical==state.cpu.affinity and row.cpu_id==state.cpu.cpu_id
    assert row.cluster_id==first.cluster and row.cluster_type==b'E' and first.cluster_type==1
    assert row.state==b'waiting'
    return dict(phase=name,topology_bytes_compared=1456,config_byte_equal=True,
                original_row_matches=True,observed_current_affinity_equal=True,
                row=summary(name,state)['xnu_first_cpu'])


if __name__=='__main__':
    seed=cold_seed()
    before=bytes(seed)
    target=saved('parse-target.json.gz')
    assert not target['status'] and target['stop']==0xfffffe000815b890
    with tempfile.TemporaryDirectory() as tmp:
        fn=compile_session(tmp)
        rows=[compare(fn,name,seed,target) for name in ('constructor','handoff')]
    assert bytes(seed)==before
    out=handoff.LIVE/'monitor-first-cpu'
    out.mkdir(exist_ok=True)
    write(out/'compact.json',dict(status='PASS_MONITOR_FIRST_CPU',cases=rows,
          retained_parser_instructions=target['instructions'],input_unchanged=True,
          scope='First row with 21G93 KC cold declarations and default software mask, '
                'using the current AP copy and its published tree. Registration remains pending.'))
    print('PASS_MONITOR_FIRST_CPU',rows,flush=True)
