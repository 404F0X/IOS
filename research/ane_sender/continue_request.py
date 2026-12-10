"""Continue the new default registry with actual controller dependency writers.

This Frame is the creator retained by the completed server lifecycle, never
the earlier registry's 407c8 request or worker handle.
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
from ane_inspect import macho


def check(payload,source_checkpoint,artifact_root,map_directory,output,resume_checkpoint=None):
    raw=payload.read_bytes()
    original=json.loads(source_checkpoint.read_text())
    assert original['frame']['pc']=='0x3d3d0'
    saved=json.loads(resume_checkpoint.read_text()) if resume_checkpoint else original
    bus=worker.WorkerMemory(raw)
    for r in saved['ram']:
        bus.put(int(r['address'],16),bytes.fromhex(r['data']))
    frame=load_frame(worker.handler_adapter.load_abi(artifact_root),saved)
    arch=WorkerState(**saved['architecture'])
    address=ctypes.addressof(frame)
    output.mkdir(parents=True,exist_ok=True)
    inputs=list(saved.get('request_inputs',[]))
    observations=list(saved.get('request_observations',[]))
    exceptions=list(saved.get('request_exceptions',[]))
    completed={r['label']:r for r in observations if not r.get('error')}
    pending=observations[-1]['label'] if observations and observations[-1].get('error') else None
    def get(a,n=8):
        return int.from_bytes(bytes(bus.bytes[a+k] for k in range(n)),'little')
    def save(label=None):
        state=worker.checkpoint(frame,arch,bus)
        state.update(request_inputs=inputs,request_observations=observations,request_exceptions=exceptions)
        (output/'checkpoint.json').write_text(json.dumps(state,indent=2)+'\n')
        (output/'trace.json').write_text(json.dumps(dict(inputs=inputs,observations=observations,
            exceptions=exceptions,accesses=bus.accesses,events=bus.events,
            failed_beat=getattr(bus,'failed_beat',None)),indent=2)+'\n')
        if label:
            (output/(label+'-checkpoint.json')).write_text(json.dumps(state,indent=2)+'\n')
            (output/(label+'-trace.json')).write_text((output/'trace.json').read_text())
    def run(end,label):
        for _ in range(100):
            stop=worker.handler_adapter.run(bus,arch,frame,artifact_root=artifact_root,map_directory=map_directory,boundary=end)
            if frame.error==8:
                continue
            if frame.error==2 and frame.pc==0x9B764:
                arch.capture_active_sp(frame)
                svc=arch.enter_svc(frame,int.from_bytes(raw[frame.pc+0x4000:frame.pc+0x4004],'little'))
                worker.handler_adapter.run(bus,arch,frame,artifact_root=artifact_root,map_directory=map_directory,boundary=0x92D60)
                if frame.error or frame.pc!=0x92D60:
                    break
                eret=arch.eret(frame,int.from_bytes(raw[frame.pc+0x4000:frame.pc+0x4004],'little'))
                exceptions.append(dict(svc=svc,eret=eret))
                continue
            break
        observations.append(dict(label=label,pc=hex(frame.pc),error=int(frame.error),
            x0=hex(frame.x[0]),sp=hex(frame.sp),lr=hex(frame.x[30]),stop=stop))
        save(label if not frame.error and frame.pc==end else None)
        assert not frame.error and frame.pc==end,observations[-1]
    def block(start,end,label):
        if label in completed:
            return
        if pending!=label:
            frame.pc=start
        run(end,label)

    # These missing bytes are the target Mach-O's zero-fill singleton state.
    for a in (0x508598,0x508828,0x508848):
        if a not in bus.bytes:
            segment=next(s for s in macho(raw)['segments'] if int(s['vmaddr'],16)<=a<int(s['vmaddr'],16)+s['vmsize'])
            assert a>=int(segment['vmaddr'],16)+segment['filesize']
            bus.put(a,bytes(8))
            inputs.append(dict(address=hex(a),size=8,source='previously unmapped zero-fill singleton BSS'))
    if not resume_checkpoint:
        frame.x[19]=0x220000
    block(0x3D2E8,0x3D324,'actual-manager-constructor')
    manager=get(0x220160)
    assert manager and get(0x508598)==manager
    assert get(manager)==0xD4508
    assert get(0x220178)==0x9C3408
    if 'new-manager-real-barrier' not in completed:
        if pending!='new-manager-real-barrier':
            frame.pc,frame.x[0],frame.x[30]=0x24570,manager,0x400D00
            inputs.append(dict(source='explicit barrier call ABI on this lifecycle creator',
                entry='0x24570',x0=hex(manager),return_boundary='0x400d00'))
        run(0x400D00,'new-manager-real-barrier')
    # Independent constructor field blocks: only history fields are needed by
    # receive. The unrelated +118 store is outside these selected block ABIs.
    for start,end,label in ((0x3CD5C,0x3CD60,'history-default-load'),
                            (0x3CD6C,0x3CD74,'history-default-publish'),
                            (0x3CD7C,0x3CD84,'history-capacity-arguments'),
                            (0x3CD88,0x3CD98,'history-real-allocation')):
        if label not in completed and pending!=label:
            frame.x[19]=0x220000
        block(start,end,label)
    history=get(0x220108)
    assert history and get(0x220114,4)==16
    for a,data,why in ((0x280040,bytes([0xCC])*4,'AP state output backing, uninitialized'),
                       (0x280220,(0x290000).to_bytes(8,'little'),'explicit AP driver association'),
                       (0x290096,b'\x01','explicit AP driver active byte')):
        if any(a+k not in bus.bytes for k in range(len(data))):
            assert all(a+k not in bus.bytes for k in range(len(data)))
            bus.put(a,data)
            inputs.append(dict(address=hex(a),data=data.hex(),source=why))
    if 'new-input-actual-ap-set2-writer' not in completed:
        if pending!='new-input-actual-ap-set2-writer':
            frame.x[19],frame.x[24]=0x280000,0
            inputs.append(dict(source='retained explicit AP runtime/packet and aperture inputs; no registry handles',
                ap='0x280000',driver='0x290000',packet='0x2800b8',endpoint=0,
                physical_read='0x900002000',physical_write='0x900004000'))
        block(0xFFFFFE0008F05FC0,0xFFFFFE0008EAF31C,'new-input-actual-ap-set2-writer')
    assert get(0x2800BC,2)==0x2A
    if 'new-set2-afpp-prerequisite' not in completed:
        if pending!='new-set2-afpp-prerequisite':
            frame.x[0:4]=(0x220000,0x2800B8,0x30,0x240000)
            frame.x[30]=0x400D10
        block(0x3E280,0x41D84,'new-set2-afpp-prerequisite')
    assert get(0x220245,1)==0 and get(0x220244,1)==0
    assert get(history,4)==0x2A and get(0x220110,4)==1
    report=dict(status='PASS',cases=1,source_checkpoint=str(source_checkpoint),same_frame_and_bus=ctypes.addressof(frame)==address,
        entry='0x3d3d0 + controller producer block3d2e8 ABI',next_pc=hex(frame.pc),
        manager=hex(manager),worker=hex(get(manager+0x108)),queue=hex(get(manager+0x68)),
        worker_context=hex(get(get(manager+0x108)+0x48)),
        queue_indices=[get(get(manager+0x68)+o,4) for o in (0x10,0x14)],
        manager_sequence=get(manager+0x110),reply_value=get(get(manager+0x78)),
        server=hex(get(0x220178)),done=get(0x220244,1),old_request_resumed=False,
        history=hex(history),afpp_loaded=get(0x220245,1),
        remaining='endpoint0 SET2 reached actual AFPPLoaded prerequisite. Actual opcode205 request/program input is absent; +245 producer3f970 and +244 producer416c0 have not run.',
        observations=observations,explicit_inputs=inputs)
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('payload','source-checkpoint','artifact-root','map-directory','output'):
        p.add_argument('--'+n,required=True,type=Path)
    p.add_argument('--resume-checkpoint',type=Path)
    check(**vars(p.parse_args()))
