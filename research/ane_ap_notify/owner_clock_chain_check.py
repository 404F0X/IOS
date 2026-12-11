"""Host-only restore of the new clock continuation, no guest replay."""
from pathlib import Path
import owner_clock_chain as owner

if __name__=='__main__':
    root=Path('../../ane-owner-clock-chain')
    saved,bus,arch,frame,engine=owner.restore_checkpoint(
        Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),Path('../recovered-artifacts'),root)
    check=saved['check'];native=owner.pool.read(root/'native-counter-boundary.json.gz')
    assert(native['frame']['pc'],native['error'],native['detail'])==('0x94644',3,'0xd53be028')
    assert saved['original_factory_frame']['pc']=='0x2300c'
    assert arch.state()==saved['architecture']and engine.frame is frame
    assert check['parent_guest_replay']==check['allocation_return_services']==check['base_return_services']==0
    assert check['new_original_instructions']==sum(r['instructions']for r in check['stages'])
    if check['owner_complete']:
        assert owner.pool.value(bus,0x5087A0)==int(check['owner'],16)==owner.pool.value(bus,int(check['configuration'],16)+0x80)
        assert all(check['independent_C'].values())
    if 'registry_growth'in check:
        growth=check['registry_growth'];assert owner.pool.value(bus,0x50AE18,4)==growth['new_capacity']==10
        assert(frame.pc,frame.error,frame.detail)==(0x9F7BC,1,0x7C300FF8)
        assert 0x7C300FF8 not in bus.bytes and int(frame.x[0])==0x7C301000
        assert growth['independent_C_all_registry_bytes']
    if check['full_factory_returned']:
        assert frame.pc==0x3D2B4 and not frame.error
        assert owner.pool.value(bus,0x508878)==int(frame.x[0])
    result=dict(status='PASS',guest_instructions_executed=0,restored_bytes=len(bus.bytes),pc=hex(frame.pc),
        owner_complete=check['owner_complete'],factory_returned=check['full_factory_returned'],
        native_counter_frame_preserved=True,counter_reads=arch.counter_reads,clock_profile=owner.CLOCK,
        current_registry_capacity=owner.pool.value(bus,0x50AE18,4))
    owner.pool.write(root/'restore-check.json',result);print(__import__('json').dumps(result))
