"""Stage only AFPP producers independent of missing AP IOSurface data.

Each case branches from the preserved new-registry checkpoint. These explicit
block/function ABIs do not deliver an incomplete AP packet to the live queue.
"""
import argparse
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
    assert saved['frame']['pc']=='0x41d84'
    output.mkdir(parents=True,exist_ok=True)
    rows=[]
    for case in ('ap-header','firmware-sender','firmware-consumer-allocation'):
        bus=worker.WorkerMemory(raw)
        for r in saved['ram']:
            bus.put(int(r['address'],16),bytes.fromhex(r['data']))
        f=load_frame(worker.handler_adapter.load_abi(artifact_root),saved)
        arch=WorkerState(**saved['architecture'])
        assert not any(0x7C0000<=a<0x7D1000 for a in bus.bytes)
        bus.put(0x7C0000,bytes([0xCC])*0x3000)
        f.sp,f.x[30]=0x7C2F00,0x400F00
        get=lambda a,n=8:int.from_bytes(bytes(bus.bytes[a+k] for k in range(n)),'little')
        server=get(0x220178)
        before=get(server+0x110)
        if case=='ap-header':
            # Block ABI: X8 points to AP driver configuration. This input byte
            # is deliberately absent, and X10's surface is not fabricated.
            f.pc,f.x[29],f.x[8]=0xFFFFFE0008F05C8C,f.sp+0xB0,0x29E0E9
            expected,missing=0xFFFFFE0008F05CB4,0x29E0E9
        elif case=='firmware-sender':
            f.pc,f.x[0],f.x[1]=0x8841C,server,0x7D0010
            expected,missing=0x8845C,0x7D0030
        else:
            # Worker consumer ABI length/index correspond to actual8841c's
            # dispatch4 wire. Its absent metadata stays unmapped.
            f.pc,f.x[0],f.x[1],f.x[2],f.x[3]=0x884BC,server,4,0x40,0x7D0000
            expected,missing=0x886FC,0x7D0028
        stop=worker.handler_adapter.run(bus,arch,f,artifact_root=artifact_root,
            map_directory=map_directory,boundary=0x400F00)
        state=worker.checkpoint(f,arch,bus)
        state['afpp_stage']=dict(case=case,source_checkpoint=str(source_checkpoint),
            independent_staged_abi=True,live_set2_request_resumed=False)
        (output/(case+'-checkpoint.json')).write_text(json.dumps(state,indent=2)+'\n')
        (output/(case+'-trace.json')).write_text(json.dumps(dict(stop=stop,accesses=bus.accesses,
            failed_beat=getattr(bus,'failed_beat',None)),indent=2)+'\n')
        assert f.error==1 and f.pc==expected,(case,hex(f.pc),f.error,stop)
        assert bus.failed_beat[0]==missing
        assert get(0x220245,1)==get(0x220244,1)==0
        row=dict(case=case,pc=hex(f.pc),missing_address=hex(missing),error=int(f.error),
            controller_done=0,afpp_loaded=0)
        if case=='ap-header':
            packet=f.sp+0x30
            assert get(packet+4,2)==0x205 and get(packet+8,4)==1
            row.update(packet=hex(packet),raw_partial_packet=bytes(bus.bytes[packet+k] for k in range(0x38)).hex())
        elif case=='firmware-sender':
            assert get(server+0x110)==before+1
            row.update(sequence_before=before,sequence_after=get(server+0x110))
        else:
            allocation=get(server+0x5180)
            assert allocation and all(allocation+k in bus.bytes for k in range(0xC110))
            assert get(server+0x5A70,1)==0
            row.update(server=hex(server),allocation=hex(allocation),allocation_size='0xc110',
                actual_allocation_publication='0x886f4 ->server+0x5180',program_metadata_not_read=True)
        rows.append(row)
    report=dict(status='PASS',cases=len(rows),source_checkpoint=str(source_checkpoint),
        execution='independent staged producer ABIs; original new lifecycle checkpoint retained',results=rows,
        explicit_inputs='fresh 0x7c0000..0x7c3000 CC stack storage; missing AP configuration/IOSurface metadata remain unmapped')
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('payload','source-checkpoint','artifact-root','map-directory','output'):
        p.add_argument('--'+n,required=True,type=Path)
    check(**vars(p.parse_args()))
