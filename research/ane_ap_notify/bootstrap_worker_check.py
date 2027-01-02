"""Consume the saved new worker target and C results; never execute guest code."""
import ctypes as C
from pathlib import Path
import bootstrap_worker as branch


if __name__=='__main__':
    root=Path('../../ane-bootstrap-worker');p=branch.pool
    saved,bus,arch,frame,engine=branch.restore_checkpoint(
        Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),Path('../recovered-artifacts'),root)
    check=saved['check'];get=lambda a,n=8:p.value(bus,a,n)
    region=lambda a,n:bytes(bus.bytes[a+j]for j in range(n))
    assert(frame.pc,frame.error,frame.detail)==(0x94878,0,0)
    assert arch.state()==saved['architecture']and engine.frame is frame
    assert check['new_original_instructions']==sum(r['instructions']for r in check['stages'])==4348
    assert[stage['instructions']for stage in check['stages']]==[3571,388,389]
    assert check['ancestor_guest_replay']==check['allocation_return_services']==check['free_return_services']==check['base_return_services']==0
    assert check['independent_C_ready_transitions']and check['independent_C_full348B_worker_context']
    before=p.read(root/'native-worker-ERET-boundary.json.gz');old=branch.client.unpack(before['ram_overlay'])
    for address in(0x7D200000,0x7D500000):assert region(address,0x10000)==bytes(old[address+j]for j in range(0x10000))
    returned=p.read(root/'actual-worker-ERET.json.gz');assert returned['independent_C']
    assert returned['initial_frame']['x']==returned['frame']['x']and returned['initial_frame']['q']==returned['frame']['q']
    assert returned['frame']['pc']=='0x9c254'and returned['frame']['sp']=='0x78135610'
    wrapper=int(returned['frame']['x'][0],16);owner=get(0x5087A0);manager=int(check['manager'],16)
    assert wrapper==get(owner+0x78)+0xF0 and get(wrapper+0x48)==branch.WORKER
    assert get(wrapper+0x58)==0x23C84 and get(wrapper+0x60)==manager
    startup=int(check['startup_event'],16);gate=int(check['worker_gate'],16)
    assert get(manager+0x78)==startup and get(manager+0x80)==gate
    assert get(startup)==0 and get(gate)==branch.WORKER and get(branch.BOOTSTRAP+0x18)==0
    assert bytes(get(t+0x2A,1)for t in(branch.BOOTSTRAP,branch.TERMINATOR,branch.WORKER))==bytes([0,3,3])
    assert get(branch.MASK)==1 and get(branch.COUNT,4)==1
    assert get(0xD9E28)==branch.WORKER and int(frame.x[10])==branch.BOOTSTRAP
    assert int(frame.x[21])==get(branch.BOOTSTRAP+0x48)==0
    # A new C SVC-state check consumes the saved actual worker SVC inputs.
    svc_before=p.read(root/'native-worker-gate-SVC.json.gz');svc_after=p.read(root/'actual-worker-gate-SVC-delivery.json.gz')
    initial=svc_before['frame'];state=svc_before['architecture'];mode=state['exception_profile']
    model=C.CDLL(str((root/'reference.so').resolve()))
    svc=model.bootstrap_svc_reference;svc.argtypes=[C.c_uint64]*6+[C.POINTER(C.c_uint64)];svc.restype=None
    expected=(C.c_uint64*6)();svc(int(initial['nzcv'],16),int(state['daif'],16),int(initial['pc'],16),int(initial['sp'],16),mode['sp_el1'],mode['vbar_el1'],expected)
    event=svc_after['event']
    assert list(expected)==[int(event[k],16)for k in('elr_el1','spsr_el1','esr_el1','sp_el0')]+[int(svc_after['frame'][k],16)for k in('pc','sp')]
    assert svc_after['frame']['x']==initial['x']and svc_after['frame']['q']==initial['q']and event['far_el1']is None
    threads=(C.c_uint64*3)(branch.BOOTSTRAP,branch.TERMINATOR,branch.WORKER)
    nodes=b''.join(region(t,16)for t in threads)
    priorities=bytes(get(t+0x28,1)for t in threads);states=bytes(get(t+0x2A,1)for t in threads)
    ready=model.bootstrap_svc_ready;ready.restype=C.c_int;ready.argtypes=[C.c_void_p]*5+[C.c_uint,C.c_uint64,C.c_uint32]
    assert ready(region(branch.HEADS,0x400),threads,nodes,priorities,states,3,get(branch.MASK),get(branch.COUNT,4))
    result=dict(status='PASS',guest_instructions_executed=0,restored_bytes=len(bus.bytes),new_original_instructions=4348,
        modelled_worker_ERET=1,modelled_worker_SVC=1,pc=hex(frame.pc),component_dependency_boundary=True,
        manager=hex(manager),wrapper=hex(wrapper),native_owner_slot_source=True,startup_signal=hex(startup),worker_wait_gate=hex(gate),
        C_complete64_heads3_nodes_and_states=True,C_worker_SVC=True,C_saved348B_worker_context=True,
        selected_bootstrap=hex(int(frame.x[10])),selected_context=hex(int(frame.x[21])),current_still_worker=hex(get(0xD9E28)),
        config_and_suspended_factory_stacks_preserved=True,full_factory_returned=False,
        counter_reads_added=arch.counter_reads-before['architecture']['counter_reads'],
        remaining_dependency='original finite bootstrap requires real context allocation/save;94874 reads+48=0,94884 current publication not executed')
    p.write(root/'restore-check.json',result);print(__import__('json').dumps(result))
