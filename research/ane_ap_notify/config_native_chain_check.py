"""Restore the new strict MMU boundary without guest execution."""
from pathlib import Path
import config_native_chain as config

if __name__=='__main__':
    out=Path('../../ane-config-native-chain')
    saved,bus,arch,frame,engine=config.restore_checkpoint(
        Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
        Path('../recovered-artifacts'),out)
    assert(frame.pc,frame.error,frame.detail,frame.x[8])==(0x967E8,3,0xD5087808,0x38000)
    assert saved['config_entry_frame']['pc']=='0x1cbc8'
    assert saved['retained_other_caller_frame']['pc']=='0x8570c'
    assert config.pool.value(bus,0x5085B8)==int(saved['check']['configuration'],16)
    assert config.pool.value(bus,0x508718)==int(saved['check']['VM_root'],16)
    assert config.pool.value(bus,0x50A548,4)==1 and arch.daif==0x80
    assert engine.frame is frame
    check=dict(status='PASS',guest_instructions_executed=0,restored_bytes=len(bus.bytes),
        pc=hex(frame.pc),translation_VA=hex(frame.x[8]),entry_pc=saved['config_entry_frame']['pc'],
        retained_class_caller=saved['retained_other_caller_frame']['pc'])
    config.pool.write(out/'restore-check.json',check)
    print(__import__('json').dumps(check))
