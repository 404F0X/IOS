"""Check the new resumable receiver boundary without executing any guest."""
from pathlib import Path
import factory_receiver as factory

if __name__=='__main__':
    out=Path('../../ane-factory-receiver')
    saved,bus,arch,frame,engine=factory.restore_checkpoint(
        Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
        Path('../recovered-artifacts'),out)
    receiver=int(saved['receiver'],16)
    assert(frame.pc,frame.error,frame.detail)==(0xBC64,1,0x50858C)
    assert factory.pool.value(bus,receiver)==0xD83E0
    assert(factory.pool.value(bus,receiver+0x18),factory.pool.value(bus,receiver+0x20))==(1,2)
    assert 0x50858C not in bus.bytes and 0x508878 not in bus.bytes
    assert engine.frame is frame and arch.daif==0x80
    result=dict(status='PASS',guest_instructions_executed=0,restored_bytes=len(bus.bytes),
        receiver=hex(receiver),pc=hex(frame.pc),missing=hex(frame.detail),class_indices=[1,2])
    factory.pool.write(out/'restore-check.json',result)
    print(__import__('json').dumps(result))
