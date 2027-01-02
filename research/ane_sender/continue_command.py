"""Continue only the newly queued SET2 dispatch2, from the accepted sender state."""
import argparse
import ctypes
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ane_worker'))
import check as worker
from check_accounting import load_frame
from machine import WorkerState
from ane_inspect import macho
from ipc_buffer_validation import read_va


def check(payload, source_checkpoint, artifact_root, map_directory, output):
    raw = payload.read_bytes()
    saved = json.loads(source_checkpoint.read_text())
    assert saved['frame']['pc'] == '0x23dec'
    bus = worker.WorkerMemory(raw)
    for r in saved['ram']:
        bus.put(int(r['address'], 16), bytes.fromhex(r['data']))
    frame = load_frame(worker.handler_adapter.load_abi(artifact_root), saved)
    arch = WorkerState(**saved['architecture'])
    address = ctypes.addressof(frame)
    observations, exceptions, inputs = [], [], []
    output.mkdir(parents=True, exist_ok=True)
    def get(a, n=8):
        return int.from_bytes(bytes(bus.bytes[a+k] for k in range(n)), 'little')
    def put(a, data, source):
        bus.put(a,data)
        inputs.append(dict(address=hex(a),size=len(data),source=source))
    # Accepted manager startup used the base CIOObject vptr. The originating
    # SET2 object is the derived ANE manager. Execute its actual constructor
    # field blocks on a separate Frame, retaining every live queue/thread field.
    init=worker.handler_adapter.load_abi(artifact_root).Frame()
    init.sp=0x743000
    init.x[0],init.x[19]=0x200000,0x200000
    for start,end in ((0x144A4,0x144B4),(0x14594,0x145A0),
                      (0x14744,0x14758),(0x14768,0x14778)):
        init.pc=start
        init.x[19],init.x[20],init.x[21]=0x200000,1,0x2047E8
        worker.handler_adapter.run(bus,arch,init,artifact_root=artifact_root,
                                   map_directory=map_directory,boundary=end)
        assert init.error==0 and init.pc==end,(hex(init.pc),bus.failed_beat)
    assert get(0x200000)==0xD4508 and get(0x2002C0,4)==0
    put(0xD4508,read_va(raw,macho(raw)['segments'],0xD4508,0xB8),'immutable derived ANE manager vtable')
    parent=0x760000
    put(parent,bytes(0x40),'upstream empty parent descriptor/list/count')
    for a,fmt,v in ((0x200010,'<Q',parent),(0x2047A0,'<Q',0),(0xD9D70,'<I',0)):
        put(a,struct.pack(fmt,v),'explicit upstream parent/optional registration/cache initial state')
    for a,size in ((0x250000,0x10C0),(0x252000,0x20C0)):
        put(a,bytes(size),'AP-owned shared memory backing delivered by original SET2 mappings')
    irq=0x770000
    put(irq,bytes(0x50),'upstream unconstructed IRQ manager object storage')
    put(0x770100,b'ANE bounded IRQ manager\0','upstream IRQ manager name')
    put(0x5085D8,bytes(8),'upstream unpublished IRQ manager singleton')
    init.pc,init.x[0],init.x[1],init.x[2],init.x[30]=0x8ACC,irq,0x770100,0,0x400A00
    worker.handler_adapter.run(bus,arch,init,artifact_root=artifact_root,
                               map_directory=map_directory,boundary=0x400A00)
    assert init.error==0 and init.pc==0x400A00,(hex(init.pc),bus.failed_beat)
    assert get(0x5085D8)==irq and get(irq)==0xD4248 and get(irq+0x40,4)==4
    parsed=macho(raw)
    for a,n in ((0xD4248,0x50),(0xD9F70,0x60),(0xCDC98,0x48)):
        put(a,read_va(raw,parsed['segments'],a,n),'immutable target IRQ/HAL object and vtables at boot')
    # Bounded architectural interface inputs: an inactive IRQ ID and local
    # mask-register backing. These are explicit experimental platform state.
    put(0x780000,struct.pack('<I',0xFFFFFFFF)+bytes(12),'explicit inactive HAL IRQ ID and disabled flag storage')
    put(0x790000,bytes(0x2000),'explicit local IRQ register backing, initial mask words zero')
    for a,v in ((0xD9F78,0x790000),(0xD9FB0,0x780000),(0xD9FB8,0x780008)):
        put(a,struct.pack('<Q',v),'explicit HAL register-base/current-ID/flag pointer input')
    put(0x780100,b''.join(struct.pack('<QQ',0,0x780100+n*16) for n in range(8)),
        'upstream empty eight-bucket HAL callback map with self-pointing tail links')
    put(0xD9F98,struct.pack('<I',8),'upstream callback hash bucket count')
    put(0xD9FA8,struct.pack('<Q',0x780100),'upstream callback hash bucket storage')
    def save():
        (output/'checkpoint.json').write_text(json.dumps(worker.checkpoint(frame,arch,bus),indent=2)+'\n')
        (output/'trace.json').write_text(json.dumps(dict(observations=observations, exceptions=exceptions,
            explicit_inputs=inputs, accesses=bus.accesses, events=bus.events,
            failed_beat=getattr(bus,'failed_beat',None)),indent=2)+'\n')
    def resume(boundary, label):
        while True:
            stop = worker.handler_adapter.run(bus,arch,frame,artifact_root=artifact_root,
                                              map_directory=map_directory,boundary=boundary)
            if frame.error != 2 or frame.pc != 0x9B764:
                break
            arch.capture_active_sp(frame)
            svc=arch.enter_svc(frame,int.from_bytes(raw[frame.pc+0x4000:frame.pc+0x4004],'little'))
            worker.handler_adapter.run(bus,arch,frame,artifact_root=artifact_root,
                                       map_directory=map_directory,boundary=0x92D60)
            if frame.error or frame.pc != 0x92D60:
                break
            eret=arch.eret(frame,int.from_bytes(raw[frame.pc+0x4000:frame.pc+0x4004],'little'))
            exceptions.append(dict(svc=svc,eret=eret))
        observations.append(dict(label=label,pc=hex(frame.pc),error=int(frame.error),
            x0=hex(frame.x[0]),x1=hex(frame.x[1]),sp=hex(frame.sp),lr=hex(frame.x[30]),stop=stop))
        save()
        assert frame.error == 0 and frame.pc == boundary, observations[-1]
    resume(0x171E4, 'actual dispatch2 enqueue -> sender wait -> worker resume -> virtual command dispatch')
    resume(0x17A9C, 'actual switch index2 selects complete ring setup handler')
    resume(0x1A7F8, 'worker setup builds rings -> command reply -> scheduler restores original waiting sender')
    report=dict(status='PASS',cases=1,source_checkpoint=str(source_checkpoint),
        same_frame_and_bus=ctypes.addressof(frame)==address,observations=observations,
        next_pc=hex(frame.pc),manager_vptr=hex(get(0x200000)))
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('payload','source-checkpoint','artifact-root','map-directory','output'):
        p.add_argument('--'+name,required=True,type=Path)
    check(**vars(p.parse_args()))
