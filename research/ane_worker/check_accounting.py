"""Resume only saved A4490 state through real accounting and worker startup handshake."""
import argparse
import ctypes
import json
from pathlib import Path
import struct

import check as worker
from machine import WorkerState


def load_frame(abi,saved):
    f=abi.Frame()
    q=bytes.fromhex(saved['frame']['q'])
    if len(q)!=ctypes.sizeof(f.q):
        raise ValueError('checkpoint SIMD state must have exactly512 bytes')
    f.x[:]=[int(x,16) for x in saved['frame']['x']]
    f.pc,f.sp,f.nzcv=(int(saved['frame'][k],16) for k in ('pc','sp','nzcv'))
    ctypes.memmove(ctypes.addressof(f.q),q,len(q))
    return f


def check(payload,source_checkpoint,artifact_root,map_directory,output):
    raw=payload.read_bytes()
    saved=json.loads(source_checkpoint.read_text())
    bus=worker.WorkerMemory(raw)
    for region in saved['ram']:
        bus.put(int(region['address'],16),bytes.fromhex(region['data']))
    abi=worker.handler_adapter.load_abi(artifact_root)
    frame=load_frame(abi,saved)
    assert frame.pc==0xA4490
    address=ctypes.addressof(frame)
    arch=WorkerState(**saved['architecture'])
    old_counter=arch.cntpct_el0
    arch.cntpct_el0+=196
    # New finite runtime clock sample/frequency, never claimed as device data.
    # The old checkpoint used raw boot bytes whose frequency field is zero.
    old_frequency=int.from_bytes(bytes(bus.bytes[0xD9D28+n] for n in range(4)),'little')
    bus.put(0xD9D28,struct.pack('<I',25_000_000))
    observations=[]
    output.mkdir(parents=True,exist_ok=True)
    def get(a,n=8):
        return int.from_bytes(bytes(bus.bytes[a+k] for k in range(n)),'little')
    def resume(boundary,label):
        stop=worker.handler_adapter.run(bus,arch,frame,artifact_root=artifact_root,
                                        map_directory=map_directory,boundary=boundary)
        observations.append(dict(label=label,pc=hex(frame.pc),error=int(frame.error),
            x0=hex(frame.x[0]),x1=hex(frame.x[1]),lr=hex(frame.x[30]),sp=hex(frame.sp),stop=stop))
        (output/'checkpoint.json').write_text(json.dumps(worker.checkpoint(frame,arch,bus),indent=2)+'\n')
        (output/'trace.json').write_text(json.dumps(dict(observations=observations,
            accesses=bus.accesses,events=bus.events,failed_beat=getattr(bus,'failed_beat',None)),indent=2)+'\n')
        assert frame.error==0 and frame.pc==boundary,observations[-1]
    resume(0x3875C,'complete real accounting query returns to worker wrapper')
    first_ticks=int(frame.x[0])
    assert first_ticks==196,first_ticks
    resume(0x387D0,'all six real accounting queries and conversion wrappers have returned')
    wrapper=int(frame.x[19])
    raw_ticks=[get(wrapper+off) for off in (0x78,0x80,0x88)]
    scaled=[get(wrapper+off) for off in (0x90,0x98,0xA0)]
    assert raw_ticks==[196,0,0] and scaled==[7,0,0],(raw_ticks,scaled)
    assert get(wrapper+0xA8)==196 and get(wrapper+0xC0)==7
    startup_event=get(wrapper+0x70)
    assert get(startup_event)==1
    resume(0x23C84,'real startup wait consumes target-produced signal then branches to manager callback')
    assert get(startup_event)==0
    resume(0x38088,'actual manager callback calls current-thread-to-manager lookup')
    assert ctypes.addressof(frame)==address
    assert frame.x[0]==0x3E0000 and frame.x[1]==0
    assert get(0x340010,4)==0 and get(0x340014,4)==1 and get(0x342000)==0x310000
    report=dict(status='PASS',cases=1,source_checkpoint=str(source_checkpoint),
        reran_constructor=False,same_frame_and_bus=True,new_target_instructions=260,
        correction='A4490 is an accounting tick query, not an event creation service. A46ec converts those ticks using timer vtable+30.',
        explicit_runtime_inputs=dict(cntpct_before=hex(old_counter),cntpct_after=hex(arch.cntpct_el0),
            old_frequency_hz=old_frequency,frequency_hz=25_000_000,
            provenance='Finite synthetic clock advancement/frequency; target instructions compute all query results. No current-device clock observation.'),
        queries=dict(thread_id=2,masks=[2,4,8],raw_ticks=raw_ticks,scaled=scaled,
            lookup_path='A4490 -> A4590 ->9bf28(registry ID2) ->thread+a8 ->A4698 stable accounting snapshot',
            conversion='A46ec -> target timer vtable CDAA0+30 ->99b4c: ticks*1000000/frequency when timer+58=0'),
        startup_handshake=dict(wrapper=hex(wrapper),event=hex(startup_event),before=1,after=0,
            source='Existing checkpoint: constructor target389a4/9a97c produced signal; real387d4/9ab1c now consumes it.'),
        observations=observations,next=dict(pc=hex(frame.pc),x0=hex(frame.x[0]),x1=hex(frame.x[1]),
            lr=hex(frame.x[30]),service='38088(owner,thread_id0=current): manager lookup, requires owner registry lock/pool registration'),
        next_input_gap=dict(owner_pool_count=get(0x3E0090),registered_worker_slot=0,
            lookup_requires='38088 searches pool slots1..count-1; existing finite pool count1/slot0 cannot satisfy that lookup. Owner+68 lock input is also zero. Need actual owner/pool registration producer, not a copied manager result.'),
        barrier=dict(read_index=0,write_index=1,replied=False),accesses=bus.accesses,events=bus.events)
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(status='PASS',cases=1,raw_ticks=raw_ticks,converted=scaled,
        startup_signal_consumed=True,next_pc=hex(frame.pc),barrier_replied=False)))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--payload',required=True,type=Path)
    p.add_argument('--source-checkpoint',required=True,type=Path)
    p.add_argument('--artifact-root',required=True,type=Path)
    p.add_argument('--map-directory',required=True,type=Path)
    p.add_argument('--output',required=True,type=Path)
    a=p.parse_args()
    check(a.payload,a.source_checkpoint,a.artifact_root,a.map_directory,a.output)
