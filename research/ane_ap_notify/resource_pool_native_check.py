"""Restore only the newly completed pools and both pending caller contexts."""
from pathlib import Path
import resource_pool_native as native

if __name__=='__main__':
    out=Path('../../ane-resource-pool-native')
    saved,bus,arch,frame,engine=native.restore_checkpoint(
        Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
        Path('../recovered-artifacts'),out)
    check=saved['check'];cfg=int(check['configuration'],16)
    assert(frame.pc,frame.error,frame.x[0])==(0x8570C,0,0)
    assert native.pool.value(bus,0x50858C,1)==1
    assert native.pool.value(bus,0x508758)==int(check['mutex_pool'],16)
    assert native.pool.value(bus,0x508760)==int(check['semaphore_pool'],16)
    pending=native.pool.restore_frame(native.pool.load_abi(Path('../recovered-artifacts')),check['configuration_native_prefix_frame'])
    assert pending.pc==0x1CBC8 and pending.x[0]==cfg
    snapshot=native.pool.read(out/'pending-full-config-constructor.json.gz')
    old=native.client.unpack(snapshot['ram_overlay'])
    assert bytes(bus.bytes[native.STACK+j]for j in range(0x10000))==bytes(old[native.STACK+j]for j in range(0x10000))
    assert pending.sp<native.SP and frame.sp==native.CALL_SP
    assert engine.frame is frame and arch.daif==0x80
    result=dict(status='PASS',guest_instructions_executed=0,restored_bytes=len(bus.bytes),
        pc=hex(frame.pc),config_pending_pc=hex(pending.pc),config_pending_stack_bytes_preserved=0x10000,
        class_return=hex(frame.x[0]),native_resources=3052)
    native.pool.write(out/'restore-check.json',result)
    print(__import__('json').dumps(result))
