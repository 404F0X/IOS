"""Independent new boot-default input: actual resource/registry/server constructors.

The old 407c8 request is deliberately outside this new registry lifecycle.
worker.check supplies its documented creator/blocked-sender/platform input;
the new parameter words and all resource/owner/server outputs are target writes.
"""
import argparse
from dataclasses import asdict
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ane_worker'))
import check as worker
from ane_inspect import macho
from ipc_buffer_validation import read_va
from check_accounting import load_frame
from machine import WorkerState


class Completed(Exception):
    pass


def check(payload,source_checkpoint,artifact_root,map_directory,output,resume_checkpoint=None):
    raw=payload.read_bytes()
    parsed=macho(raw)
    output.mkdir(parents=True,exist_ok=True)
    result={}
    recovered=json.loads(resume_checkpoint.read_text()) if resume_checkpoint else None

    def prepare(bus,arch,frame,_resume):
        inputs=list(recovered.get('server_boot_inputs',[])) if recovered else []
        observations=list(recovered.get('server_boot_observations',[])) if recovered else []
        exceptions=list(recovered.get('server_boot_exceptions',[])) if recovered else []
        if recovered and not observations:
            trace=json.loads((resume_checkpoint.parent/'trace.json').read_text())
            observations=trace['observations']
            exceptions=trace['exceptions']
        completed={r['label']:r for r in observations if r.get('error')==0}
        pending=observations[-1]['label'] if observations and observations[-1].get('error') else None
        def put(a,data,why):
            bus.put(a,data)
            inputs.append(dict(address=hex(a),size=len(data),source=why))
        def get(a,n=8):
            return int.from_bytes(bytes(bus.bytes[a+k] for k in range(n)),'little')
        def save(label):
            state=worker.checkpoint(frame,arch,bus)
            state['server_boot_inputs']=inputs
            state['server_boot_observations']=observations
            state['server_boot_exceptions']=exceptions
            (output/'checkpoint.json').write_text(json.dumps(state,indent=2)+'\n')
            (output/'trace.json').write_text(json.dumps(dict(case='independent real boot defaults',
                observations=observations,exceptions=exceptions,inputs=inputs,
                accesses=bus.accesses,events=bus.events,
                failed_beat=getattr(bus,'failed_beat',None)),indent=2)+'\n')
            if label:
                (output/(label+'-checkpoint.json')).write_text(json.dumps(state,indent=2)+'\n')
        def run(end,label):
            for chunk in range(100):
                stop=worker.handler_adapter.run(bus,arch,frame,artifact_root=artifact_root,map_directory=map_directory,boundary=end)
                if frame.error==8:
                    continue  # Exact saved PC/state; only the finite instruction budget renews.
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
        def call(pc,args,label):
            if label in completed:
                return int(completed[label]['x0'],16)
            if pending!=label:
                frame.pc,frame.x[30]=pc,0x400D00
                frame.x[:len(args)]=args
            run(0x400D00,label)
            return int(frame.x[0])

        # New boot case: fresh singleton/once/TLS/registry initialization inputs.
        # The source supplies old blocked bytes only; its active owner/request is
        # never resumed or re-registered in this case.
        initial_regions=((0x3E0000,0xD8),(0x50A9F0,0x118),(0x50A9D0,0x20),
                    (0x50AC98,0x18),(0x50AC32,2),(0x50AB68,0xC0),
                    (0x50A590,0x10),(0x5086F8,8),(0x508720,0x98),
                    (0x50A310,8),(0x750000,0x400),(0x220000,0x260))
        for a,n in initial_regions if not recovered else ():
            put(a,bytes(n),'new independent boot input: unpublished resource/owner/TLS/object state')
        if not recovered:
            put(0x50858C,b'\1','optional object logging disabled in the explicit boot case')
            put(0xD9D28,struct.pack('<I',25_000_000),'explicit platform timer rate')
            put(0x751000,b'ANE boot defaults\0','boot object name ABI')
            put(0x743800,b'CANEController\0','controller base name ABI')
            assert not any(0x800000<=a<0xA00000 for a in bus.bytes)
            put(0x800000,bytes([0xCC])*0x200000,'new unused arena, no allocator metadata')
        if 0x3100A8 not in bus.bytes:
            put(0x310050,bytes(0x60),'complete inherited blocked-thread tail, same explicit accounting input as owner lifecycle')
            put(0x3E8000,bytes(0x40),'inherited blocked-thread accounting initial state')
            put(0x3100A8,struct.pack('<Q',0x3E8000),'inherited blocked-thread accounting object pointer')
        # Hydrate immutable target data without replacing existing mutable input.
        for a in range(0xD4000,0xD9D00):
            if a not in bus.bytes:
                bus.bytes[a]=raw[a+0x4000]
        inputs.append(dict(address='0xd4000',size=0x5D00,source='missing immutable target DATA/vtable bytes; existing mutable words retained'))
        if 0x508710 not in bus.bytes:
            put(0x508710,bytes(8),'unpublished zero-fill BSS alignment global')
            put(0xD9D7C,read_va(raw,parsed['segments'],0xD9D7C,4),'target cache-line size boot word read by9595c')
            helper=worker.handler_adapter.load_abi(artifact_root).Frame()
            helper.pc,helper.sp=0x2B86C,0x3D8000
            helper_arch=WorkerState(**asdict(arch))
            stop=worker.handler_adapter.run(bus,helper_arch,helper,artifact_root=artifact_root,map_directory=map_directory,boundary=0x2B878)
            assert not helper.error and helper.pc==0x2B878,(hex(helper.pc),stop)
            observations.append(dict(label='actual cache alignment producer2b86c',pc=hex(helper.pc),error=0,x0=hex(helper.x[0])))
        call(0x99F98,[0x600000,0x800000,0x200000],'arena')
        assert get(0x600080)==1
        call(0x323C4,[0x750000,0x751000,0],'boot-identity')
        if 'boot-default-words' not in completed:
            frame.pc,frame.x[0],frame.x[22]=0x1CB78,0x750000,0
            run(0x1CBB4,'boot-default-words')
        defaults={hex(offset):get(0x750000+offset) for offset in (0xC0,0xD0,0xD8,0xE0,0xE8,0xF0,0xF8)}
        assert list(defaults.values())==[64,1024,1024,2028,1024,128,64]
        resources=[]
        for slot,ctor,offset,name,width in (
            (0x508748,0x341A0,0xD0,0xB81EA,0x58),
            (0x508758,0x34960,0xD8,0xB8201,0x58),
            (0x508760,0x34BF8,0xE0,0xB8256,0x58),
            (0x508798,0x37378,0xE8,0xB8271,0x60),
            (0x5086F8,0x2AF1C,0xC0,0xB81CF,0x60),
            (0x5087B0,0x3AC14,0xF8,0xB8293,0x58)):
            capacity=get(0x750000+offset)
            storage=call(0x940B4,[width],'resource-storage-'+hex(ctor))
            obj=call(ctor,[storage,name,0x750000,capacity],'resource-'+hex(ctor))
            assert obj==storage==get(slot),(hex(slot),hex(obj),hex(storage))
            resources.append(dict(constructor=hex(ctor),object=hex(obj),slot=hex(slot),capacity=capacity))
        count=get(0x7500F0)
        call(0x37680,[0x3E0000,0xB828A,0x750000,count],'owner-default128')
        assert get(0x5087A0)==0x3E0000 and get(0x3E0090)==128
        pool=get(0x3E0078)
        call(0x323C4,[0x220000,0x743800,0x750000],'controller-identity')
        if 'controller-vptr' not in completed:
            frame.pc,frame.x[0]=0x3CCDC,0x220000
            run(0x3CCE8,'controller-vptr')
        if pending!='server-complete':
            frame.pc,frame.x[19]=0x3D3A4,0x220000
        run(0x3D3D0,'server-complete')
        server=get(0x220178)
        assert server and get(0x50A310)==server and get(server)==0xD8588
        assert get(server+0x108) and get(pool+0xF0+0x48)==get(server+0x108)
        assert get(server+0x5AC0)==0x000000FF000000FF
        report=dict(status='PASS',cases=1,case='independent real boot-default constructor lifecycle',
            original_request_resumed=False,source_checkpoint=str(source_checkpoint),
            initial_context='ane_worker.check documented independent creator/stack/heap/blocked-sender fixture; no old request Frame enters this registry',
            defaults=defaults,resources=resources,
            registry=hex(pool),registry_capacity=count,server=hex(server),worker=hex(get(server+0x108)),
            context=hex(get(get(server+0x108)+0x48)),published_controller_178=hex(get(0x220178)),
            done=get(0x220244,1),observations=observations,explicit_inputs=inputs)
        (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
        print(json.dumps({k:v for k,v in report.items() if k not in ('observations','explicit_inputs')}))
        result.update(report)
        raise Completed()

    try:
        if recovered:
            bus=worker.WorkerMemory(raw)
            for r in recovered['ram']:
                bus.put(int(r['address'],16),bytes.fromhex(r['data']))
            abi=worker.handler_adapter.load_abi(artifact_root)
            prepare(bus,WorkerState(**recovered['architecture']),load_frame(abi,recovered),None)
        else:
            worker.check(payload,source_checkpoint,artifact_root,map_directory,output,
                prepare_owner=prepare,return_after_construct=True)
    except Completed:
        return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('payload','source-checkpoint','artifact-root','map-directory','output'):
        p.add_argument('--'+n,required=True,type=Path)
    p.add_argument('--resume-checkpoint',type=Path)
    check(**vars(p.parse_args()))
