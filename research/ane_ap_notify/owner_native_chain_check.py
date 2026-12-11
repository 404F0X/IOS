"""Restore the new owner hardware boundary without guest execution."""
from pathlib import Path
import owner_native_chain as owner

if __name__=='__main__':
    out=Path('../../ane-owner-native-chain')
    saved,bus,arch,frame,engine=owner.restore_checkpoint(
        Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
        Path('../recovered-artifacts'),out)
    assert(frame.pc,frame.error,frame.detail)==(0x94644,3,0xD53BE028)
    assert saved['original_factory_frame']['pc']=='0x2300c'
    assert owner.pool.value(bus,0x508748)==int(saved['check']['spin_pool'],16)
    assert owner.pool.value(bus,0x5087A0)==0 and 0x508878 not in bus.bytes
    assert engine.frame is frame and arch.daif==0x80 and bus.owner_native_publishers
    check=dict(status='PASS',guest_instructions_executed=0,restored_bytes=len(bus.bytes),
        owner_pc=hex(frame.pc),hardware='CNTPCT_EL0',original_factory_pc=saved['original_factory_frame']['pc'],
        native_spin_resources=1024,owner_published=False)
    owner.pool.write(out/'restore-check.json',check)
    print(__import__('json').dumps(check))
