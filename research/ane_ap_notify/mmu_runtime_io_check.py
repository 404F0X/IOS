"""Check Device routing on the saved original MMU tables, without guest replay."""
from __future__ import annotations
import argparse,copy,ctypes as C,json
from pathlib import Path
import mmu_runtime_configuration as parent
import mmu_runtime_io as io


class FinitePort:
    """Declared host fixture, never installed on a persisted native machine."""
    def __init__(self,saved=None):
        self.saved=copy.deepcopy(saved)if saved is not None else dict(
            kind='EXPLICIT_HOST_READ32_AND_WRITE_SINK',index=0,reads=[0xdeadbeef],writes=[])
    def read(self,request):
        if(request['PA'],request['width'],request['MAIR'])!=(0x501600040,4,0):raise KeyError('different peripheral')
        i=self.saved['index']
        if i==len(self.saved['reads']):raise KeyError('finite read input exhausted')
        self.saved['index']+=1
        return self.saved['reads'][i].to_bytes(4,'little')
    def write(self,request,data):
        if(request['PA'],request['width'],request['MAIR'])!=(0x501600040,4,0):raise KeyError('different peripheral')
        self.saved['writes'].append(dict(request=request,data=data.hex()))
    def state(self):return copy.deepcopy(self.saved)


def check(args):
    p=parent.pool;args.output.mkdir(parents=True,exist_ok=True)
    assert not(args.output/'checks.json').exists(),'passed host inputs must not rerun'
    p.write(args.output/'experiment.json',dict(
        hypothesis='Device-mapped accesses must use an explicit port even if the translated PA exists in the ordinary RAM overlay',
        expected='missing port remains strict; finite port reads and write sink never read/write ordinary backing; Normal accesses and fetch retain their paths',
        source_checkpoint=str(args.parent/'checkpoint.json.gz'),native_observation=False,
        test_RAM='four poisoned bytes at Device PA in an isolated restored host fixture',
        explicit_read32='deadbeef once',explicit_write32='c0febabe once',
        guest_instructions=0,parent_guest_replay=0,persisted_parent_modified=False))
    saved,bus,arch,frame,_=parent.restore_checkpoint(args.payload,args.artifact_root,args.parent)
    assert(frame.pc,frame.error,frame.detail)==(0x99e68,1,0x2e0000040)
    frame_before=C.string_at(C.addressof(frame),C.sizeof(frame));arch_before=arch.state()
    bus.pc=frame.pc;va,pa=frame.detail,0x501600040
    assert all(pa+j not in bus.bytes for j in range(4))
    original_size=len(bus.bytes);poison=bytes.fromhex('12345678')
    for j,value in enumerate(poison):bus.bytes[pa+j]=value
    assert hasattr(bus,'device_io'),'configuration restore must install Device routing'
    legacy=bus.device_io.normal_read(va,4)
    binding=io.install(bus);failures=[]
    def missing(label,action):
        try:action()
        except KeyError as exc:failures.append(dict(label=label,reason=repr(exc)))
        else:raise AssertionError(('expected strict missing input',label))
    missing('Device read has no port',lambda:bus.read(va,4))
    missing('Device write has no port',lambda:bus.write(va,bytes.fromhex('bebafec0')))
    missing_port_state=binding.state()
    port=FinitePort();io.install(bus,port)
    request=binding.request(va,4,'r');observed=bus.read(va,4)
    before_writes=len(bus.mmio_writes);bus.write(va,bytes.fromhex('bebafec0'))
    port_after=port.state()
    missing('Device read after one sample is exhausted',lambda:bus.read(va,4))
    state=binding.state()
    missing('port restore requires explicit factory',lambda:io.restore(bus,state))
    restored=io.restore(bus,state,FinitePort)
    missing('restored port retains exhausted position',lambda:bus.read(va,4))
    assert restored.state()==state and port.state()==port_after
    metadata=parent.snapshot(bus,arch,frame)['device_io']
    p.write(args.output/'saved-port-state.json',metadata)
    assert metadata==state
    normal_address=0xd9638
    normal=bus.read(normal_address,4)
    assert binding.request(normal_address,4,'r')is None
    assert normal==binding.normal_read(normal_address,4)
    fetched=bus.read(frame.pc,4)
    record=dict(legacy_overlay_read=legacy.hex(),request=request,finite_read=observed.hex(),
        port_after=port_after,missing_port_state=missing_port_state,strict_failures=failures,
        normal_read=normal.hex(),fetch=fetched.hex(),Frame_bytes=C.sizeof(frame),
        ordinary_Device_backing=bytes(bus.bytes[pa+j]for j in range(4)).hex(),
        writes_added=bus.mmio_writes[before_writes:])
    p.write(args.output/'observed.json',record)
    assert legacy==poison and observed==bytes.fromhex('efbeadde')
    assert record['ordinary_Device_backing']==poison.hex() and len(bus.bytes)==original_size+4
    assert fetched==bus.code[frame.pc] and len(record['writes_added'])==1
    assert len(failures)==5 and C.string_at(C.addressof(frame),C.sizeof(frame))==frame_before
    assert arch.state()==arch_before and missing_port_state==dict(version=1,port=None)
    report=dict(status='PASS_DEVICE_PORT_ROUTING_ON_TARGET_TABLES',
        target_VA=hex(va),target_PA=hex(pa),MAIR=request['MAIR'],
        prior_RAM_fallback_reproduced=True,unknown_port_strict_despite_backing=True,
        Device_writes_leave_RAM_unchanged=True,finite_port_position_restored=True,
        configuration_restore_installs_routing=True,configuration_snapshot_saves_port=True,
        full_Frame_and_architecture_unchanged=True,Normal_and_fetch_paths_equal=True,
        guest_instructions=0,parent_guest_replay=0,persisted_parent_modified=False)
    p.write(args.output/'checks.json',report);print(json.dumps(report,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name,value in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
        ('artifact-root','../recovered-artifacts'),('parent','../../ane-mmu-runtime-configuration'),('output','../../ane-mmu-runtime-io')]:
        p.add_argument('--'+name,type=Path,default=Path(value))
    check(p.parse_args())
