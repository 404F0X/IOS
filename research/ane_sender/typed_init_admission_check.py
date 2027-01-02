"""Zero target instructions: reject late entry, restore excluded evidence."""
import argparse
import json
from pathlib import Path
from typed_init import prepare_typed,StartupAdmissionError,EXCLUDED,NEEDS_PRE_EXPANSION
from initializer_registry_vm import read_checkpoint
from initializer_registry_thread import frame_json


def ram(saved):
    return {int(r['address'],16)+n:v for r in saved['ram']for n,v in enumerate(bytes.fromhex(r['data']))}


def check(kernel,payload,artifact_root,source_checkpoint,diagnostic_checkpoint,target_maps,output):
    original=read_checkpoint(source_checkpoint)
    try:prepare_typed(kernel,payload,artifact_root,source_checkpoint,target_maps)
    except StartupAdmissionError as error:
        assert error.report['status']==NEEDS_PRE_EXPANSION
        assert error.saved['frame']==original['frame']
        assert error.bus.bytes==ram(original) and error.bus.accesses==[]
        assert error.report['expander_thread']==error.report['thread']
        assert error.report['ticket_owner']==error.report['ticket_next']==2
        rejected=error.report
    else:raise AssertionError('late entry must reject before any startup execution')
    saved,bus,abi,arch,maps,image,frame,contract=prepare_typed(
        kernel,payload,artifact_root,diagnostic_checkpoint,target_maps,restore_diagnostic=True)
    historical=read_checkpoint(diagnostic_checkpoint)
    assert frame_json(frame)==historical['frame'] and bus.bytes==ram(historical)
    assert bus.accesses==[] and contract['lifecycle_status']==EXCLUDED and contract['read_only_restore']
    assert arch.provider.requests==historical['architecture']['ap_thread']['requests']
    report=dict(status='PASS',target_instructions=0,new_entry_rejection=rejected,
        excluded_diagnostic_restore=dict(status=EXCLUDED,Frame_RAM_equal=True,
            target_accesses=0,architecture_requests_added=0,source=str(diagnostic_checkpoint)),
        old_884_reexecuted=False)
    output.mkdir(parents=True,exist_ok=False)
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','payload','artifact-root','source-checkpoint','diagnostic-checkpoint','output'):
        p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--target-maps',type=Path,action='append',required=True)
    check(**vars(p.parse_args()))
