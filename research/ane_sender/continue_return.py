"""Resume the accepted command reply at 1a7f8 without rerunning worker/setup."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ane_worker'))
import check as worker
from check_accounting import load_frame
from machine import WorkerState


def check(payload,source_checkpoint,artifact_root,map_directory,output):
    raw=payload.read_bytes()
    saved=json.loads(source_checkpoint.read_text())
    assert saved['frame']['pc']=='0x1a7f8'
    bus=worker.WorkerMemory(raw)
    for r in saved['ram']:
        bus.put(int(r['address'],16),bytes.fromhex(r['data']))
    frame=load_frame(worker.handler_adapter.load_abi(artifact_root),saved)
    arch=WorkerState(**saved['architecture'])
    output.mkdir(parents=True,exist_ok=True)
    def get(a,n=8):
        return int.from_bytes(bytes(bus.bytes[a+k] for k in range(n)),'little')
    stop=worker.handler_adapter.run(bus,arch,frame,artifact_root=artifact_root,
                                  map_directory=map_directory,boundary=0x407C8)
    (output/'checkpoint.json').write_text(json.dumps(worker.checkpoint(frame,arch,bus),indent=2)+'\n')
    (output/'trace.json').write_text(json.dumps(dict(stop=stop,accesses=bus.accesses,events=bus.events,
        failed_beat=getattr(bus,'failed_beat',None)),indent=2)+'\n')
    assert frame.error==0 and frame.pc==0x407C8,(stop,hex(frame.pc),frame.error)
    assert frame.x[0]==0 and get(0x741000)==0
    assert get(0x2002C0,4)==get(0x20027C,1)==1
    assert get(0x200280)!=0 and get(0x2002A0)!=0
    report=dict(status='PASS',cases=1,source_checkpoint=str(source_checkpoint),
        next_pc=hex(frame.pc),x0=hex(frame.x[0]),sp=hex(frame.sp),
        mutex_owner=hex(get(0x741000)),controller_done=get(0x220244,1),
        endpoint_state=get(0x2002C0,4),configured=get(0x20027C,1),
        inbound=hex(get(0x200280)),outbound=hex(get(0x2002A0)),
        next='407c8 loads controller+178 companion object; original finite controller fixture has AA here')
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('payload','source-checkpoint','artifact-root','map-directory','output'):
        p.add_argument('--'+name,required=True,type=Path)
    check(**vars(p.parse_args()))
