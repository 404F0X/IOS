"""Restore the changed-input lifecycle and check its new native boundary, guest0."""
import gzip
from pathlib import Path
import registry_bootstrap as native


if __name__=='__main__':
    root=Path('../../ane-registry-bootstrap');pool=native.pool
    aggregate=pool.read(root/'checks.json');first=aggregate['registry_lifecycle']
    assert first['first_table']=='0xd98a0'and first['first_native_header']=='0x4a'
    assert(first['first_capacity'],first['grown_capacity'])==(8,16)
    assert first['old_table_really_freed']and first['independent_C_first_allocation_full4096B']and first['independent_C_growth_free_full4096B']
    with gzip.open(root/'prepool/native-registry-growth-copy-zero-publish-and-old-free-pcs.gz','rt')as stream:
        pcs=[int(line.strip(),16)for line in stream if line.strip()]
    assert all(pc in pcs for pc in(0x9B1D8,0x9B1E8,0x9F7BC,0x9A17C))
    saved,bus,arch,frame,engine=native.restore_checkpoint(
        Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),Path('../recovered-artifacts'),root)
    get=lambda a,n=8:pool.value(bus,a,n)
    assert aggregate['new_original_instructions']==sum(aggregate['branch_instructions'].values())
    assert aggregate['unchanged_parent_input_replay']==aggregate['allocation_return_services']==aggregate['free_return_services']==aggregate['base_return_services']==0
    assert(frame.pc,frame.error,frame.detail)==(0x9BA6C,1,0)
    assert engine.frame is frame and arch.state()==saved['architecture']
    table=get(0x50AE10);assert table==0xD9818 and get(0x50AE18,4)==16
    threads=[get(table+i*8)for i in range(3)]
    assert threads==[native.THREAD,0xD92C8,0xD89D0]
    assert[get(t+0x10)for t in threads]==[0,1,2]
    assert get(0x5087A0)==int(saved['check']['owner'],16)
    assert 0x7C301000 not in bus.bytes and 0x7C300FF8 not in bus.bytes
    assert get(native.THREAD)==get(native.THREAD+8)==0
    assert int(frame.x[0])==native.THREAD and int(frame.x[10])==0
    assert get(native.THREAD+0x2A,1)==3 and get(native.THREAD+0x18)==frame.sp
    # The scheduler-dependent unlink has not acquired writable backing at0.
    assert 0 not in bus.bytes and not saved['check']['full_factory_returned']
    assert saved['original_factory_frame']['pc']=='0x2300c'
    result=dict(status='PASS',guest_instructions_executed=0,restored_bytes=len(bus.bytes),
        new_original_instructions=aggregate['new_original_instructions'],pc=hex(frame.pc),error=1,missing_address='0x0',
        registry=hex(table),capacity=16,thread_IDs=[0,1,2],threads=[hex(t)for t in threads],
        native_first_allocate_grow_free_C_full4096B=True,old_finite_table_absent=True,
        owner=hex(get(0x5087A0)),full_factory_returned=False,
        remaining_dependency='bootstrap thread native scheduler/runnable-list producer;0/+8 are still0 at real semaphore wait unlink')
    pool.write(root/'restore-check.json',result);print(__import__('json').dumps(result))
