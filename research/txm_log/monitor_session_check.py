"""Compare independent target projections with the single native C session."""
from contextlib import closing
import struct
import tempfile

from monitor_session import compile_session,execute,summary
from cold_check import handoff,load,write,log
from monitor_start_check import install
from monitor_ap_input_check import COPIED
from monitor_kernel_config_check import independent
from monitor_tree_check import python_tree


def compare_startup(state,name):
    expected=load(handoff.LIVE/'txm-startup-metadata'/(name+'.json'))['target']
    m=state.startup.metadata
    assert state.startup.attempted and state.startup.status==0
    assert hex(m.lookup.stop)==expected['stop'] and m.lookup.found
    assert bytes(m.range)[:48].hex()==expected['initial']
    assert [m.range.physical,m.range.rounded]==expected['calls'][:2]
    assert expected['tree']==state.txm.cold.log.dt
    assert m.range.property_offset==expected['reads'][-1][1]
    return dict(initial_bytes=48,range_matched=True,instructions=expected['instructions'])


def compare(fn,name,records=0,vector=b''):
    state,space,actions,requested=execute(fn,name,records=records,vector=vector)
    printed=summary(name,state)
    print(printed,flush=True)
    assert not state.failed and state.attempted==(31 if records else 191)
    assert state.publication.stores==(95 if name=='caller' else 103)
    assert actions==(80 if name=='caller' else 83)
    phase='exit' if name=='handoff' else name
    saved,o,_=install(phase,'target')
    with closing(saved):
        ap=independent(saved,o)
        mask={i for i,b in enumerate(state.kernel_written) if b}
        assert mask==COPIED|{0} and len(mask)==state.kernel.output_bytes==125
        assert all(state.kernel_config[i]==state.txm.cold.config[i]==ap['config'][i] for i in mask)
        assert state.kernel.published and state.kernel.output_writes==18
        base=state.txm.cold.log.dt
        def tree_read(off,n):
            return saved.read(ap['locate'](base+off,n),n)
        wire,nodes,_=python_tree(tree_read,state.txm.cold.log.dt_length)
        for key,value in wire.items():
            actual=getattr(state.tree,key)
            if isinstance(actual,bytes): actual=actual.decode()
            assert actual==value,(key,actual,value)
        cpu=state.cpu
        assert cpu.slots.completed==cpu.cpu_nodes==10
        assert cpu.slot_matches==cpu.node_matches==1
        assert cpu.slot==cpu.affinity==cpu.ordinal==cpu.cpu_id==0
        assert cpu.record==state.slots[cpu.slot].record
        node=nodes['/device-tree/cpus/'+cpu.name.decode()]
        assert int.from_bytes(node['reg'],'little')==cpu.affinity
        assert int.from_bytes(node['cpu-id'],'little')==cpu.cpu_id
        assert cpu.state==node['state'].split(b'\0')[0]
        assert state.txm.cold.log.tickets==state.txm.cold.log.completed
        if records:
            assert not state.startup.attempted
            assert requested==[(log.BOOT+0x800,8)] and state.layout.count==0
            assert space[log.N:]==b'\xa5'*(len(space)-log.N)
            if vector:
                assert state.txm.cold.stop==0x22890 and not state.record.waiting
                assert state.record.physical==ap['locate'](int.from_bytes(vector[:8],'little'),0x4000)
            else:
                assert state.txm.cold.stop==0x20808 and state.record.waiting
        else:
            assert not requested and state.txm.cold.stop==0x20894
            if name!='caller': printed['startup_reference']=compare_startup(state,name)
            assert state.layout.stop==0x1b324 and state.layout.count==64
            assert bytes(state.layout.bytes)==saved.read(ap['locate'](state.layout.source,64),64)
            assert space[log.N:]==bytes(0x8000)+b'\xa5'*0x4000
    return dict(**printed,external_actions=actions,matched_configuration_bytes=len(mask),
                caller_list_words=len(requested),declared_records=records)


def main():
    sample=load(handoff.LIVE/'txm-caller-records/checks.json')['actors']['target']['records']['items']
    caller_head=struct.pack('<Q',int(sample[0]['input'],16))
    with tempfile.TemporaryDirectory() as tmp:
        fn=compile_session(tmp)
        cases=[compare(fn,'caller',10,caller_head),compare(fn,'constructor'),compare(fn,'handoff',1)]
    out=handoff.LIVE/'monitor-session'
    out.mkdir(exist_ok=True)
    write(out/'checks.json',dict(status='PASS_MONITOR_SESSION',cases=cases,
          scope='Single C entry per source. Independent original snapshot oracle for XNU, '
                'CPU, serialized ADT and device table. Only software caller and architecture inputs.'))
    print('PASS_MONITOR_SESSION')


if __name__=='__main__':
    main()
