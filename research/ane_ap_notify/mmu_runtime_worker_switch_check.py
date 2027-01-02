"""Apply existing SVC/context/selector/ERET C to only new worker-switch targets."""
from __future__ import annotations
import argparse,sys
from pathlib import Path
from types import SimpleNamespace
from mmu_runtime_callbacks_check import load,save
import mmu_runtime_thread_svc_check as svc
import mmu_runtime_thread_schedule_check as schedule

def context_check(targets:Path,payload:Path,output:Path):
    arguments=['worker-switch-SVC',
        '--before',str(targets/'before-SVC.json.gz'),
        '--delivered',str(targets/'actual-SVC-transition.json.gz'),
        '--target',str(targets/'actual-SVC-vector.json.gz'),
        '--source',str(targets/'source.json'),'--payload',str(payload),'--output',str(output)]
    previous=sys.argv
    try:sys.argv=arguments;svc.main()
    finally:sys.argv=previous

def schedule_check(args,output:Path):
    schedule.check(SimpleNamespace(targets=args.targets,payload=args.payload,output=output,
        cached_reference=False,last_stage=args.last_stage))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--targets',type=Path,default=Path('../../ane-mmu-runtime-worker-switch'))
    p.add_argument('--output',type=Path)
    p.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    p.add_argument('--stage',choices=('all','svc','schedule','eret'),default='all')
    p.add_argument('--last-stage',help='last new uninterrupted selector stage; forwarded to the existing checker')
    args=p.parse_args()
    if args.output is None:args.output=args.targets/'C'
    args.output.mkdir(parents=True,exist_ok=True)
    schedule_stages=['actual-SVC-schedule']
    if args.last_stage:
        names=load(args.targets/'source.json')['runtime_thread_svc_stages']
        schedule_stages=names[names.index('actual-SVC-schedule'):names.index(args.last_stage)+1]
    specifications=[
        ('svc',['before-SVC.json.gz','actual-SVC-transition.json.gz','actual-SVC-vector.json.gz'],
         lambda directory:context_check(args.targets,args.payload,directory)),
        ('schedule',[name+'.json.gz'for name in schedule_stages],lambda directory:schedule_check(args,directory)),
        ('eret',['before-ERET.json.gz','actual-ERET-transition.json.gz'],lambda directory:svc.eret_check(SimpleNamespace(
            before=args.targets/'before-ERET.json.gz',target=args.targets/'actual-ERET-transition.json.gz',
            payload=args.payload,output=directory)))
    ]
    reports={};pending=[]
    for name,files,run in specifications:
        if args.stage not in('all',name):continue
        directory=args.output/(name+'-'+args.last_stage if name=='schedule'and args.last_stage else name)
        receipt=directory/'checks.json'
        if receipt.exists():
            report=load(receipt);assert report['status'].startswith('PASS'),report
            reports[name]=dict(cached=True,path=str(receipt),result=report);continue
        missing=[file for file in files+['source.json']if not(args.targets/file).exists()]
        if missing:pending.append(dict(stage=name,missing=missing));continue
        if name=='schedule':
            final=load(args.targets/(schedule_stages[-1]+'.json.gz'))
            if not args.last_stage and(final['frame']['pc']!='0x92d60'or final['error']):
                pending.append(dict(stage=name,actual_stop=final['frame']['pc'],error=final['error'],
                    reason='await the new saved selector continuation through context restore'));continue
        directory.mkdir(parents=True,exist_ok=True)
        save(directory/'wrapper-input.json',dict(
            hypothesis='existing real C algorithms produce this new same-Bus second SVC and selected context without replaying old targets',
            stage=name,targets=str(args.targets),files=files,source=str(args.targets/'source.json'),
            last_stage=args.last_stage if name=='schedule'else None,
            counter_input='saved late ledgers admitted only at their actual strict MRS point; initial CPU bank retained'if name=='schedule'else'own initial architectural inputs',
            guest_instructions=0,Unicorn_runs=0,old_C_scopes_reexecuted=0,new_RAM_inputs=0))
        run(directory);report=load(receipt);assert report['status'].startswith('PASS'),report
        reports[name]=dict(cached=False,path=str(receipt),result=report)
    saved_results={}
    for directory in sorted(args.output.iterdir()):
        receipt=directory/'checks.json'
        if directory.is_dir()and receipt.exists():
            saved=load(receipt)
            if saved['status'].startswith('PASS'):saved_results[directory.name]=dict(path=str(receipt),result=saved)
    complete_selector=next((item for item in saved_results.values()
        if item['result'].get('complete_31GPR_32SIMD_SP_PC_NZCV_equal')),None)
    completed_switch=bool('svc'in saved_results and'eret'in saved_results and complete_selector)
    counter_admissions=[]
    if complete_selector:
        experiment=load(Path(complete_selector['path']).parent/'experiment.json')
        for admission in experiment.get('late_counter_admissions',[]):
            prior=admission['before_architecture']['inputs']['counter_observations']
            current=admission['counter_input']
            counter_admissions.append(dict(stage=admission['stage'],pc=hex(admission['pc']),
                ledger_position=prior['position'],new_explicit_software_samples=len(current['observations'])-len(prior['observations']),
                native_observation=False,initial_CPU_bank_replaced=False))
    report=dict(status='PENDING_NEW_WORKER_SWITCH_TARGETS'if pending else'PASS_NEW_WORKER_SWITCH_'+args.stage.upper()+'_C',
        scope=args.stage,
        targets=str(args.targets),stages=reports,pending=pending,saved_results=saved_results,
        completed_SVC_selector_ERET=completed_switch,late_counter_admissions=counter_admissions,
        reused_C=['mmu_runtime_thread_svc.c','mmu_runtime_thread_schedule.c'],
        guest_instructions=0,Unicorn_runs=0,old_C_scopes_reexecuted=0,new_RAM_inputs=0)
    if completed_switch:report['status']='PASS_COMPLETE_SECOND_SVC_SELECTOR_ERET_C'
    save(args.output/'checks.json',report)
    print(dict(status=report['status'],scope=args.stage,completed_SVC_selector_ERET=completed_switch,
        saved_paths={name:item['path']for name,item in saved_results.items()},
        late_counter_admissions=counter_admissions,pending=pending))

if __name__=='__main__':main()
