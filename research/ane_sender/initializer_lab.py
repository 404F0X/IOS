"""Resume the actual initializer entry with optional explicit software LAB PAC.

Default remains strict.  LAB executes the complete mapped function until its
first absent resource; no kernel GOT, stackguard or IOKit result is supplied.
"""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ane_worker'))
import check as worker
from check_accounting import load_frame
from initializer_check import InitializerArchitecture
from ap_pauth import APInstructionPAuth,lab_profile


def resume(payload,source_checkpoint,artifact_root,map_directory,output=None,lab=False):
    saved=json.loads(source_checkpoint.read_text())
    assert 0xFFFFFE0008EB1308<=int(saved['frame']['pc'],16)<0xFFFFFE0008EB18F0
    bus=worker.WorkerMemory(payload.read_bytes())
    for row in saved['ram']:bus.put(int(row['address'],16),bytes.fromhex(row['data']))
    abi=worker.handler_adapter.load_abi(artifact_root)
    frame=load_frame(abi,saved)
    provider=InitializerArchitecture()
    arch=APInstructionPAuth(provider,bus,config=lab_profile() if lab else None)
    stop=worker.handler_adapter.run(bus,arch,frame,artifact_root=artifact_root,map_directory=map_directory)
    cp=worker.checkpoint(frame,provider,bus)
    cp['architecture']=arch.report()
    cp['initializer']=dict(saved['initializer'],source_checkpoint=str(source_checkpoint),
        native_stop=stop,full_initializer_returned=False,mode_publication_reached=False,
        explicit_LAB_profile=lab,real_AP_context_bound=False,
        kernel_loader_GOT_and_stackguard_supplied=False)
    if output is not None:
        output.mkdir(parents=True,exist_ok=True)
        (output/'checkpoint.json').write_text(json.dumps(cp,indent=2)+'\n')
        (output/'trace.json').write_text(json.dumps(dict(pauth=arch.events,
            accesses=bus.accesses,events=bus.events,stop=stop),indent=2)+'\n')
        report=dict(profile=arch.report()['profile'],hardware_binding=False,
            entry=saved['frame']['pc'],stop_pc=hex(frame.pc),sp=hex(frame.sp),
            native_error=int(frame.error),native_detail=hex(frame.detail),
            missing_beat=None if not frame.error==1 else [hex(bus.failed_beat[0]),bus.failed_beat[1]],
            writes=len([r for r in bus.accesses if r[0]=='w']),
            mode_publication_reached=False,original_ap_frame_resumed=False,
            staged_x21_w20_inputs=False)
        (output/'result.json').write_text(json.dumps(report,indent=2)+'\n')
        print(json.dumps(report))
    return saved,bus,frame,arch,cp


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('payload','source-checkpoint','artifact-root','map-directory','output'):
        p.add_argument('--'+n,required=True,type=Path)
    p.add_argument('--lab',action='store_true',help='explicit public software LAB PAuth profile')
    resume(**vars(p.parse_args()))
