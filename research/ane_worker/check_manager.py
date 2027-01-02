"""One new continuation: real manager init/handshake and original barrier delivery."""
import argparse
import ctypes
import json
from pathlib import Path
import struct

import check as worker
from check_accounting import load_frame
from machine import WorkerState
from ane_inspect import macho
from ipc_buffer_validation import read_va


def check(payload,source_checkpoint,artifact_root,map_directory,output):
    raw=payload.read_bytes()
    parsed=macho(raw)
    saved=json.loads(source_checkpoint.read_text())
    assert saved['frame']['pc']=='0x400300', 'requires accepted owner-complete checkpoint, before worker construction'
    bus=worker.WorkerMemory(raw)
    for r in saved['ram']:
        bus.put(int(r['address'],16),bytes.fromhex(r['data']))
    frame=load_frame(worker.handler_adapter.load_abi(artifact_root),saved)
    arch=WorkerState(**saved['architecture'])
    address=ctypes.addressof(frame)
    manager,creator,original_queue=0x200000,0x3D0000,0x340000
    original_barrier=bytes(bus.bytes[0x304E08+k] for k in range(0x1C))
    inputs=[]
    def put(a,data,source):
        bus.put(a,data)
        inputs.append(dict(address=hex(a),size=len(data),source=source))
    def field(a,fmt,value,source='explicit upstream preconstructed-manager/resource-pool input'):
        put(a,struct.pack(fmt,value),source)
    def get(a,n=8):
        return int.from_bytes(bytes(bus.bytes[a+k] for k in range(n)),'little')
    # Fresh preconstructed manager object; init23564 produces every semaphore,
    # queue and worker pointer. The original queued message remains in its queue.
    name=bytes(bus.bytes[manager+0x18+k] for k in range(32))
    put(manager,bytes(0x180),'preconstructed manager storage, no runtime services or inherited semaphore aliases')
    put(manager+0x18,name,'existing upstream manager name')
    put(0x3F1000,bytes(32),'upstream eight-command history buffer')
    put(0x50A590,bytes(0x10),'upstream empty wait-descriptor pool; actual 9a890 allocates and links its first block')
    field(manager,'<Q',0xD4938,'actual target manager vtable')
    field(manager+0x90,'<I',0x74)
    field(manager+0xA0,'<Q',0x3F1000)
    put(0xD4938,read_va(raw,parsed['segments'],0xD4938,0xB8),'immutable target manager vtable')
    # Queue resources are upstream inputs; 3464c actually selects each resource,
    # 9088 allocates cells, and 92cc publishes the queue-notification semaphore.
    base,count,width=0x720000,2,0x38
    put(base,bytes(0x400),'upstream queue resource pool descriptor/free queue')
    put(base+0x1000,bytes(count*width),'uninitialized queue resource objects')
    for a,fmt,v in ((0x5086F8,'<Q',base),(base+0x40,'<I',count),(base+0x50,'<Q',base+0x100),
            (base+0x100,'<I',count+1),(base+0x108,'<Q',8),(base+0x114,'<I',count),
            (base+0x118,'<Q',base+0x200)):
        field(a,fmt,v)
    for n in range(count):
        put(base+0x200+n*9,b'\1'+struct.pack('<Q',base+0x1000+n*width),'resource identity in real free queue')
    observations=[]
    exceptions=[]
    output.mkdir(parents=True,exist_ok=True)
    def save():
        (output/'checkpoint.json').write_text(json.dumps(worker.checkpoint(frame,arch,bus),indent=2)+'\n')
        (output/'trace.json').write_text(json.dumps(dict(inputs=inputs,observations=observations,
            accesses=bus.accesses,events=bus.events,exceptions=exceptions),indent=2)+'\n')
    def resume(boundary,label):
        while True:
            stop=worker.handler_adapter.run(bus,arch,frame,artifact_root=artifact_root,map_directory=map_directory,boundary=boundary)
            if frame.error!=2 or frame.pc!=0x9B764:
                break
            arch.capture_active_sp(frame)
            svc=arch.enter_svc(frame,int.from_bytes(raw[frame.pc+0x4000:frame.pc+0x4004],'little'))
            worker.handler_adapter.run(bus,arch,frame,artifact_root=artifact_root,map_directory=map_directory,boundary=0x92D60)
            if frame.error or frame.pc!=0x92D60:
                break
            eret=arch.eret(frame,int.from_bytes(raw[frame.pc+0x4000:frame.pc+0x4004],'little'))
            exceptions.append(dict(svc=svc,eret=eret))
        observations.append(dict(label=label,pc=hex(frame.pc),error=int(frame.error),
            x0=hex(frame.x[0]),x1=hex(frame.x[1]),sp=hex(frame.sp),lr=hex(frame.x[30]),stop=stop))
        save()
        assert frame.error==0 and frame.pc==boundary,observations[-1]
    # Full function with ordinary upstream ABI; terminator and worker are selected
    # by the existing real scheduler, and creator returns on its retained stack.
    frame.pc=0x23564
    frame.x[0],frame.x[1],frame.x[2],frame.x[3],frame.x[30]=manager,0x100,0,0,0x400500
    resume(0x400500,'complete manager23564 -> worker startup ack -> creator gate signal -> function return')
    thread=get(manager+0x108)
    queue,ready,reply,gate=(get(manager+n) for n in (0x68,0x70,0x78,0x80))
    assert len({ready,reply,gate,0x342000})==4
    assert get(0xD9E28)==creator and get(0x31002A,1)==3 and get(0x342000)==0x310000
    assert get(reply)==0 and get(gate)==1 and get(queue+0x30)==ready
    (output/'initialized-checkpoint.json').write_text(json.dumps(worker.checkpoint(frame,arch,bus),indent=2)+'\n')
    # Preserve the original already queued barrier through real queue APIs. The
    # source queue belongs to the inherited sender state; no node fields or ready
    # signal are copied into the new manager queue by the host.
    field(0x3F1100,'<Q',0,'explicit queue API output storage')
    frame.pc,frame.x[0],frame.x[1],frame.x[30]=0x9A5D4,original_queue,0x3F1100,0x400600
    resume(0x400600,'real dequeue of original queued barrier from inherited sender queue')
    node=get(0x3F1100)
    assert node==0x304E08 and get(node+0x18,4)==0xFFFFFFFB
    frame.pc,frame.x[0],frame.x[1],frame.x[2],frame.x[30]=0x90A0,queue,node,0x342000,0x400700
    resume(0x400700,'real asynchronous queue delivery preserves original barrier and reply owner')
    assert frame.x[0]==0 and get(ready)==1 and get(0x342000)==0x310000
    # A normal creator wait lets the real worker resume its retained handshake.
    frame.pc,frame.x[0],frame.x[30]=0x9AB1C,0x3E7000,0x400800
    resume(0x250F4,'creator blocks -> real worker gate consume/release -> event select -> barrier consume/reply')
    assert ctypes.addressof(frame)==address and get(0xD9E28)==thread
    assert get(manager+0x80)==0 and get(manager+0x48)==node
    assert get(queue+0x10,4)==get(queue+0x14,4)==1
    assert get(manager+0x98)==1 and get(manager+0xF8)==1
    assert get(0x3F1000,4)==0xFFFFFFFB and get(0x31002A,1)==0 and get(0x342000)==0
    assert bytes(bus.bytes[node+k] for k in range(0x1C))==original_barrier
    report=dict(status='PASS',cases=1,source_checkpoint=str(source_checkpoint),same_frame_and_bus=True,
        new_target_instructions=json.loads((map_directory/'build.json').read_text())['new_instructions'],
        worker=hex(thread),manager=hex(manager),queue=hex(queue),ready=hex(ready),reply=hex(reply),startup_gate=hex(gate),
        lifecycle='full23564 manager init -> new distinct semaphore resources -> real creator/worker handshake -> real queue API delivery of original node -> worker250ac/2557c/25dac consumes and replies',
        original_node=hex(node),original_source_queue=hex(original_queue),original_barrier_bytes=original_barrier.hex(),barrier_consumed=True,
        barrier=dict(command='-5',read=1,write=1,history_count=1,processed_count=1,sender_state=0,reply_owner=0),
        next=dict(pc=hex(frame.pc),service='worker event loop after completed barrier; creator and terminator blocked, sender runnable',
            sender_context_input=hex(get(0x310048)),
            gap='Old sender thread+48 context pointer remains inherited fixture AA; stopped before next worker wait/context selection.'),
        explicit_inputs=inputs,observations=observations)
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(status='PASS',cases=1,barrier_consumed=True,next_pc=hex(frame.pc),worker=hex(thread))))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('payload','source-checkpoint','artifact-root','map-directory','output'):
        p.add_argument('--'+name,required=True,type=Path)
    a=p.parse_args()
    check(a.payload,a.source_checkpoint,a.artifact_root,a.map_directory,a.output)
