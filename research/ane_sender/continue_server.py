"""Extend live heap with a raw unused arena, then run the real server producer."""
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
from ipc_buffer_validation import read_va


def check(payload,source_checkpoint,artifact_root,map_directory,output,resume_checkpoint=None,resource_checkpoint=None):
    raw=payload.read_bytes()
    saved=json.loads(source_checkpoint.read_text())
    assert saved['frame']['pc']=='0x407c8'
    bus=worker.WorkerMemory(raw)
    producer=json.loads(resume_checkpoint.read_text()) if resume_checkpoint else saved
    for r in producer['ram']:
        bus.put(int(r['address'],16),bytes.fromhex(r['data']))
    abi=worker.handler_adapter.load_abi(artifact_root)
    request=load_frame(abi,saved)
    request_arch=WorkerState(**saved['architecture'])
    frame=load_frame(abi,producer) if resume_checkpoint else abi.Frame()
    arch=WorkerState(**producer['architecture'])
    if not resume_checkpoint:
        frame.sp=0x742F00
        frame.x[:]=[0x100+n for n in range(31)]
    original_request=bytes(request)
    arena,size=0x800000,0x200000
    if not resume_checkpoint:
        assert not any(arena<=a<arena+size for a in bus.bytes)
        bus.put(arena,bytes([0xCC])*size)
    inputs=[dict(address=hex(arena),size=hex(size),source='explicit new unused 2MiB RAM arena, initial CC; no allocator headers/free links supplied')]
    observations=[]
    output.mkdir(parents=True,exist_ok=True)
    def get(a,n=8):
        return int.from_bytes(bytes(bus.bytes[a+k] for k in range(n)),'little')
    def save():
        (output/'producer-checkpoint.json').write_text(json.dumps(worker.checkpoint(frame,arch,bus),indent=2)+'\n')
        (output/'request-checkpoint.json').write_text(json.dumps(worker.checkpoint(request,request_arch,bus),indent=2)+'\n')
        (output/'trace.json').write_text(json.dumps(dict(inputs=inputs,observations=observations,
            accesses=bus.accesses,events=bus.events,failed_beat=getattr(bus,'failed_beat',None)),indent=2)+'\n')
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
            observations.append(dict(svc=svc,eret=eret))
        observations.append(dict(label=label,pc=hex(frame.pc),error=int(frame.error),
            x0=hex(frame.x[0]),sp=hex(frame.sp),lr=hex(frame.x[30]),stop=stop))
        save()
        assert frame.error==0 and frame.pc==boundary,observations[-1]
    if not resume_checkpoint:
        frame.pc,frame.x[0],frame.x[1],frame.x[2],frame.x[30]=0x99F98,0x600000,arena,size,0x400B00
        resume(0x400B00,'real heap99f98 registers raw arena and publishes free block')
        assert frame.x[0]==0 and get(0x600080)==1
        (output/'arena-checkpoint.json').write_text(json.dumps(worker.checkpoint(frame,arch,bus),indent=2)+'\n')
    parsed=macho(raw)
    # Immutable actual vtables needed by the full object constructor.
    bus.put(0xD8588,read_va(raw,parsed['segments'],0xD8588,0xD0))
    for a in (0x50A310,0x5087B0,0x508798):
        if a not in bus.bytes:
            segment=next(s for s in parsed['segments'] if int(s['vmaddr'],16)<=a and a+8<=int(s['vmaddr'],16)+s['vmsize'])
            value=(bytes(8) if a>=int(segment['vmaddr'],16)+segment['filesize']
                   else read_va(raw,parsed['segments'],a,8))
            bus.put(a,value)
            inputs.append(dict(address=hex(a),data=value.hex(),source='previously unmapped target boot singleton bytes'))
    if get(0x5087B0)==0 or get(0x508798)==0:
        helper=abi.Frame()
        helper_arch=WorkerState(**saved['architecture'])
        def invoke(pc,args):
            helper.pc,helper.sp,helper.x[30]=pc,0x742800,0x400C00
            helper.x[:len(args)]=args
            stop=worker.handler_adapter.run(bus,helper_arch,helper,artifact_root=artifact_root,map_directory=map_directory,boundary=0x400C00)
            if helper.error or helper.pc!=0x400C00:
                (output/'resource-checkpoint.json').write_text(json.dumps(worker.checkpoint(helper,helper_arch,bus),indent=2)+'\n')
                save()
            assert helper.error==0 and helper.pc==0x400C00,(hex(helper.pc),stop,getattr(bus,'failed_beat',None))
            return int(helper.x[0])
        if resource_checkpoint:
            resource=json.loads(resource_checkpoint.read_text())
            helper=load_frame(abi,resource)
            helper_arch=WorkerState(**resource['architecture'])
            stop=worker.handler_adapter.run(bus,helper_arch,helper,artifact_root=artifact_root,map_directory=map_directory,boundary=0x400C00)
            if helper.error or helper.pc!=0x400C00:
                (output/'resource-checkpoint.json').write_text(json.dumps(worker.checkpoint(helper,helper_arch,bus),indent=2)+'\n')
                save()
            assert helper.error==0 and helper.pc==0x400C00,(hex(helper.pc),stop,getattr(bus,'failed_beat',None))
        for global_slot,ctor,obj_size,name in ((0x508798,0x37378,0x60,0xB8271),(0x5087B0,0x3AC14,0x58,0xB8293)):
            if get(global_slot)==0:
                bus.put(0xD5208 if global_slot==0x5087B0 else 0xD50F8,read_va(raw,parsed['segments'],0xD5208 if global_slot==0x5087B0 else 0xD50F8,0x40))
                storage=invoke(0x940B4,[obj_size])
                result=invoke(ctor,[storage,name,0,16])
                assert get(global_slot)==result==storage
                inputs.append(dict(resource_capacity=16,constructor=hex(ctor),source='explicit resource-count ABI; object/storage/queue/resources allocated and initialized by target'))
        (output/'resources-ready.json').write_text(json.dumps(worker.checkpoint(frame,arch,bus),indent=2)+'\n')
    if get(0x220010)==0xAAAAAAAAAAAAAAAA:
        # The old controller fixture omitted its base object identity. Rebuild
        # only that actual base constructor, before the live server registers
        # itself with the controller's genuine descriptor/child list.
        helper=abi.Frame()
        helper_arch=WorkerState(**saved['architecture'])
        bus.put(0x743800,b'CANEController\0')
        helper.pc,helper.sp=0x323C4,0x742800
        helper.x[0],helper.x[1],helper.x[2],helper.x[30]=0x220000,0x743800,0,0x400C00
        stop=worker.handler_adapter.run(bus,helper_arch,helper,artifact_root=artifact_root,map_directory=map_directory,boundary=0x400C00)
        if helper.error or helper.pc!=0x400C00:
            (output/'identity-checkpoint.json').write_text(json.dumps(worker.checkpoint(helper,helper_arch,bus),indent=2)+'\n')
            save()
        assert not helper.error and helper.pc==0x400C00,(hex(helper.pc),stop,getattr(bus,'failed_beat',None))
        helper.pc,helper.x[0]=0x3CCDC,0x220000
        worker.handler_adapter.run(bus,helper_arch,helper,artifact_root=artifact_root,map_directory=map_directory,boundary=0x3CCE8)
        assert not helper.error and helper.pc==0x3CCE8
        inputs.append(dict(constructor='0x323c4 + actual controller vptr block3ccdc',
            abi='X0=existing controller220000, X1=explicit CANEController label743800, X2=0 root parent',
            source='real base-object descriptor/parent-child producer; active controller fields beyond base preserved'))
    if not resume_checkpoint:
        frame.pc,frame.x[19]=0x3D3A4,0x220000
    (output/'constructor-before-checkpoint.json').write_text(json.dumps(worker.checkpoint(frame,arch,bus),indent=2)+'\n')
    resume(0x3D3D0,'real allocation -> full88030 server constructor -> controller+178 publication')
    assert bytes(request)==original_request
    report=dict(status='PASS',cases=1,source_checkpoint=str(source_checkpoint),explicit_inputs=inputs,
        server=hex(get(0x220178)),observations=observations)
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('payload','source-checkpoint','artifact-root','map-directory','output'):
        p.add_argument('--'+n,required=True,type=Path)
    p.add_argument('--resume-checkpoint',type=Path)
    p.add_argument('--resource-checkpoint',type=Path)
    check(**vars(p.parse_args()))
