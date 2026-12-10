"""Use the live finite heap to execute the real companion producer, then caller.

No new heap/storage/result is supplied when this checkpoint lacks resources.
The saved controller request Frame is retained while its missing constructor
dependency runs under an explicit block ABI on the existing auxiliary stack.
"""
import argparse
import ctypes
import json
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ane_worker'))
import check as worker
from check_accounting import load_frame
from machine import WorkerState


def check(payload,source_checkpoint,artifact_root,map_directory,output):
    raw=payload.read_bytes()
    saved=json.loads(source_checkpoint.read_text())
    assert saved['frame']['pc']=='0x407c8'
    bus=worker.WorkerMemory(raw)
    for r in saved['ram']:
        bus.put(int(r['address'],16),bytes.fromhex(r['data']))
    abi=worker.handler_adapter.load_abi(artifact_root)
    frame=load_frame(abi,saved)
    arch=WorkerState(**saved['architecture'])
    address=ctypes.addressof(frame)
    original_frame=bytes(frame)
    def get(a,n=8):
        return int.from_bytes(bytes(bus.bytes[a+k] for k in range(n)),'little')
    controller=int(frame.x[20])
    assert controller==0x220000
    heap=get(0x50A408)
    cursor=get(heap+0x90)
    free=[]
    while cursor:
        free.append(dict(address=hex(cursor),size=hex(get(cursor)&~3)))
        cursor=get(cursor+0x10)
    output.mkdir(parents=True,exist_ok=True)
    before=dict(companion=hex(get(controller+0x178)),done=get(controller+0x244,1),
        afpp_loaded=get(controller+0x245,1),heap=hex(heap),free=free)
    init=abi.Frame()
    init.pc,init.sp,init.x[19]=0x3D3A4,0x743000,controller
    init_arch=WorkerState(**saved['architecture'])
    stop=worker.handler_adapter.run(bus,init_arch,init,artifact_root=artifact_root,
                                   map_directory=map_directory,boundary=0x3D3B8)
    assert init.error==0 and init.pc==0x3D3B8,(stop,hex(init.pc),bus.failed_beat)
    assert bytes(frame)==original_frame
    assert get(controller+0x178)==0 and get(controller+0x24C,4)==3
    assert init.x[0]==0,'This accepted finite heap has no block large enough for 0x5ac8; inspect any new resource before proceeding.'
    producer_accesses=list(bus.accesses)
    (output/'producer-checkpoint.json').write_text(json.dumps(worker.checkpoint(init,init_arch,bus),indent=2)+'\n')
    (output/'request-before-checkpoint.json').write_text(json.dumps(worker.checkpoint(frame,arch,bus),indent=2)+'\n')
    marker=len(bus.accesses)
    stop=worker.handler_adapter.run(bus,arch,frame,artifact_root=artifact_root,
                                   map_directory=map_directory,boundary=0x291A4)
    assert frame.error==0 and frame.pc==0x291A4,(stop,hex(frame.pc),bus.failed_beat)
    assert ctypes.addressof(frame)==address and frame.x[2]==0x8F9
    assert get(controller+0x244,1)==0 and get(controller+0x245,1)==1
    (output/'checkpoint.json').write_text(json.dumps(worker.checkpoint(frame,arch,bus),indent=2)+'\n')
    (output/'trace.json').write_text(json.dumps(dict(producer_accesses=producer_accesses,
        caller_accesses=bus.accesses[marker:],events=bus.events),indent=2)+'\n')
    report=dict(status='PASS',cases=1,result='real finite-heap failure and original null-companion diagnostic',
        source_checkpoint=str(source_checkpoint),same_request_frame_and_bus=True,
        explicit_new_inputs=dict(block_abi='PC3d3a4, X19=existing controller220000, SP=existing mapped auxiliary stack743000',
            new_memory_regions=0,new_heap_blocks=0),before=before,
        produced=dict(controller_companion=0,controller_24c=3,allocation_request='0x5ac8',
            allocation_result=0,allocator_attempts=sum(a[0]=='r' and a[1]==0x9A40C for a in producer_accesses)),
        next=dict(pc=hex(frame.pc),producer_pc=hex(init.pc),diagnostic_line=hex(frame.x[2]),
            message=hex(frame.x[3]),done=get(controller+0x244,1),afpp_loaded=get(controller+0x245,1)),
        blocked='Live heap contains only free block0x958. Companion allocation requests0x5ac8, both primary and fallback return0. Need genuine upstream heap lifetime/capacity before constructing companion; original SET2 caller reaches its mandatory-companion diagnostic.')
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('payload','source-checkpoint','artifact-root','map-directory','output'):
        p.add_argument('--'+n,required=True,type=Path)
    check(**vars(p.parse_args()))
