"""Produce a new LAB loader component from the rebuilt SPTM backing.

The original loader descriptor algorithm and original target producer bodies
run on the new backing.  Historical overlays and old raw/C checks are unused.
This is an explicit function-entry ABI; real boot remains at890b0 and the
original TTBR installation is unexecuted.
"""
from __future__ import annotations
import argparse
import ast
import copy
import hashlib
import importlib
import json
import os
from pathlib import Path
import sys
import traceback
from types import SimpleNamespace

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from research.recovery.sptm_boot_base import evaluate_nodes,function_nodes,jsonable
from research.sptm import adapter,startup
from research.sptm.owner_pac import OwnerPACArch,authenticate48
from research.sptm_startup_memory.mapped_view import PABackedMappedView,B
from research.sptm_startup_memory.counter_setup import CounterSetupArch,synchronize_component_pstate
from research.sptm_startup_memory.loader_layout import LoaderLayoutArch,layout,runtime_dt,align,PIN
from research.sptm_startup_memory.ctrr_range import ProjectedLoaderView,FIELDS,ENTRY
from research.sptm_startup_memory.gxf_control import SITES

REFERENCE_FORMAT='checkpoint-relative-v1'


def relative_reference(checkpoint,target):
    return Path(os.path.relpath(Path(target).resolve(),Path(checkpoint).resolve().parent)).as_posix()


def resolve_reference(checkpoint,recorded,kind=None):
    """New references are checkpoint-relative; missing kind is legacy absolute."""
    path=Path(recorded)
    if kind==REFERENCE_FORMAT:
        if path.is_absolute():raise ValueError('checkpoint-relative reference is absolute')
        return (Path(checkpoint).parent/path).resolve()
    if kind in(None,'legacy-absolute')and path.is_absolute():return path
    raise ValueError('unsupported checkpoint reference format')


def read_frame(value):
    return dict(value,q=[bytes.fromhex(q)for q in value['q']])


def bind_signer(arch,entry):
    proof=entry['proofs']['new_75300_pac']
    pc=int(proof['sign_pc'],16);modifier=int(proof['modifier'],16);signed=int(proof['signed_lr'],16)
    key=arch.key_b
    target,ok=authenticate48(signed,modifier,key['key_lo'],key['key_hi'],algorithm=key['algorithm'],version=key['version'])
    if not ok or target!=B+0x74fac:raise ValueError('target75300 saved-LR receipt mismatch')
    signer=OwnerPACArch(arch.provider,arch.memory,arch.state,config=key)
    signer.SIGN_PC=pc;signer.SITES={pc:arch.code_words[pc-B][0]}
    signer.active_context=copy.deepcopy(signer._context(arch.state['pc']))
    arch.local_signers[pc]=[signer]


def restore_base(args,*,expected_pc=B+0x947d4):
    """Restore this recovery checkpoint; execute no old target instructions.

    Only the original immutable-provider/domain constructors are extracted.
    Their temporary fixture Frame/backing is replaced by this checkpoint
    before the first fetch.  The69 prior requests are restored as data.
    """
    saved=json.loads(args.checkpoint.read_text())
    if saved['ram'].get('format')!='PA-backed component storage':
        raise ValueError('rebuilt PA-backed checkpoint required')
    api=adapter.load_artifacts(args.artifact_root)
    m=importlib.import_module('research.sptm.caller_checks')
    nodes=function_nodes(m,'prepare_owner_return');prefix=[]
    for node in nodes:
        if isinstance(node,ast.Expr)and ast.unparse(node).startswith('caller.prepare_bank_frame('):break
        prefix.append(node)
    p=SimpleNamespace(**evaluate_nodes(m,prefix,dict(api=api)))
    physical=(args.checkpoint.parent/saved['ram']['path']).read_bytes()
    if hashlib.sha256(physical).hexdigest()!=saved['ram']['sha256']:
        raise ValueError('rebuilt physical backing digest mismatch')
    stores=[dict(name=row['name'],virtual=int(row['virtual'],16),
        data=bytearray((args.checkpoint.parent/row['path']).read_bytes()),provenance=row['provenance'])
        for row in saved['separate_storage']]
    backing=PABackedMappedView(physical,saved['mapped_view_abi'],stores)
    p.backing=backing;p.domain.backing=backing;p.memory.backing=backing;p.memory.memory.backing=backing
    p.state.clear();p.state.update(read_frame(saved['frame']))
    p.context.clear();p.context.update(copy.deepcopy(saved['execution_context']))
    p.bank_arch.stack_context=copy.deepcopy(saved['stack_banks'])
    p.token=copy.deepcopy(saved['fetch_token'])
    p.finite.context.clear();p.finite.context.update(copy.deepcopy(saved['finite_context']))
    p.finite.entries[:]=copy.deepcopy(saved['finite_entries'])
    p.finite.accesses[:]=copy.deepcopy(saved['finite_accesses'])
    p.finite.requests[:]=copy.deepcopy(saved['finite_requests'])
    pipeline=p.route.a
    pipeline.pipeline.clear();pipeline.pipeline.update(copy.deepcopy(saved['pipeline']))
    pipeline.inventory=dict(complete=True,translation_context=copy.deepcopy(p.finite.context),other_context_changes=[],
        code_image=api.isb_sync.IMAGE,compiled_dispatch=api.isb_sync.DISPATCH,brbe_enabled=False)
    pipeline.published_inventory=copy.deepcopy(pipeline.inventory)
    pipeline.synchronized_epoch=pipeline.pipeline['epoch']
    keys=saved['genter_state']['mmu_el20']['pac_keys']
    inventory=dict(complete=True,ordinary_accesses='same-CompletionMemory-synchronous-return',
        tlbi_requests='same-finite-provider-complete',other_async_operations=[])
    arch=CounterSetupArch(pipeline,p.bank_arch,p.memory,p.state,key_b=keys['APIB'],key_a=keys['APIA'],
        cpu_context=copy.deepcopy(saved['cpu_register_context']),finite=p.finite,pipeline_arch=pipeline,
        scope_inventory=inventory,cold_inventory=copy.deepcopy(saved['cold_inventory']),
        control_context=copy.deepcopy(saved['gxf_control_context']),genter_context=copy.deepcopy(saved['genter_context']),
        permission_context=copy.deepcopy(saved['guarded_permission_context']),counter_context=copy.deepcopy(saved['counter_context']))
    for name,value in saved['maintenance'].items():setattr(arch,name,copy.deepcopy(value))
    for attr,key in (('control_bank','gxf_control_bank'),('genter_state','genter_state'),('genter_done','genter_done'),
        ('permission_state','guarded_permission_state'),('counter_state','counter_state')):
        setattr(arch,attr,copy.deepcopy(saved[key]))
    # The rebuilt receipt records arrival at6b8ac and then the already-guarded
    # suffix.  At6b8ac all eight ordered SITES have executed.  Its two target
    # requests are present in this same saved list; no register is supplied.
    arch.control_operation=saved.get('gxf_control_operation',len(SITES))
    arch.control_request_ids=copy.deepcopy(saved.get('gxf_control_request_ids',
        [row['id']for row in p.finite.requests if row['pc']in(B+0x6b7c0,B+0x6b828)]))
    arch.control_window=copy.deepcopy(saved.get('gxf_control_window'))
    arch.token=p.token;p.route.a=arch
    bind_signer(arch,saved)
    if expected_pc is not None and p.state['pc']!=expected_pc:raise ValueError('unexpected producer entry PC')
    return p,arch,saved


def install(p,old):
    arch=LoaderLayoutArch(old.provider,p.bank_arch,p.memory,p.state,key_b=old.key_b,key_a=old.key_a,
        cpu_context=old.cpu_context,finite=p.finite,pipeline_arch=old.pipeline_arch,scope_inventory=old.scope_inventory,
        cold_inventory=old.cold_inventory,control_context=old.control_context,genter_context=old.genter_context,
        permission_context=old.permission_context,counter_context=old.counter_context)
    for name in ('local_epoch','window','last_dsb','completed_requests','layout_dmb','unmap_window','control_bank',
        'control_operation','control_window','control_request_ids','genter_state','genter_done','permission_state',
        'counter_state','local_signers'):
        setattr(arch,name,getattr(old,name))
    p.route.a=arch;arch.token=p.token
    return arch


def overlays(before,after):
    rows=[];i=0
    while i<len(before):
        if before[i]==after[i]:i+=1;continue
        first=i
        while i<len(before)and before[i]!=after[i]:i+=1
        rows.append(dict(offset=first,bytes=bytes(after[first:i]).hex()))
    return rows


def run_target(p,arch,name,*,boundary=None,expected=None):
    first=len(p.domain.events);entry=copy.deepcopy(p.state)
    arch.component_boundaries={boundary}if boundary is not None else set()
    try:startup.execute(p.route,p.token,p.state['pc']-B,return_pc=boundary,limit=200000)
    except Exception as exc:
        pc=getattr(exc,'pc',None);why=getattr(exc,'why',str(exc))
        if expected is not None:
            if (pc,why)!=expected:raise
        elif not ((pc,why)==(boundary,'LOADER_LAYOUT_COMPONENT_BOUNDARY') or
                  (p.state['pc']==boundary and pc in(boundary,boundary-B) and why=='NEED_STARTUP_LOCAL_BODY_'+format(boundary-B,'X'))):
            raise
        stop=dict(pc=hex(p.state['pc']),reason=why)
    else:
        if boundary is None or p.state['pc']!=boundary:raise RuntimeError('expected target boundary absent')
        stop=dict(pc=hex(boundary),reason='TARGET_BOUNDARY')
    finally:synchronize_component_pstate(arch)
    rows=p.domain.events[first:]
    writes=[e for e in rows if e['kind']=='write']
    register_writes=[e for e in rows if e['kind']=='ctrr-range-shadow-register']
    report=dict(name=name,component_entry=hex(entry['pc']),stack=hex(entry['sp']),stop=stop,
        domain_events=len(rows),writes=len(writes),register_writes=len(register_writes))
    print(json.dumps(report),flush=True)
    return report,entry,rows


def counter_frame(p,saved,frame):
    """Recover the target-produced75300 frame from its diagnostic save slots."""
    proof=saved['proofs']['new_75300_pac'];entry_sp=int(proof['modifier'],16)
    diagnostic_sp=frame['sp'];memory=p.backing
    # Actual94a98 stores its caller SP;94a8c stores the caller FP.7530c
    # preserves the signed75300 return pointer in that caller frame.
    sp=memory.integer(diagnostic_sp+8);fp=memory.integer(diagnostic_sp+0x10)
    signed=memory.integer(sp+0x48)
    if (sp!=entry_sp-0x50 or fp!=sp+0x40 or signed!=int(proof['signed_lr'],16)):
        raise ValueError('preserved target counter frame does not match producer receipt')
    value=copy.deepcopy(frame);value.update(pc=B+0x753b8,sp=sp)
    value['x'][29]=fp;value['x'][30]=signed
    receipt=dict(semantics='LAB function-suffix ABI on original target-produced75300 frame',
        diagnostic_sp=hex(diagnostic_sp),counter_sp_source=dict(writer='94a98',address=hex(diagnostic_sp+8),value=hex(sp)),
        counter_fp_source=dict(writer='94a8c',address=hex(diagnostic_sp+0x10),value=hex(fp)),
        signed_lr_source=dict(writer='7530c',address=hex(sp+0x48),value=hex(signed)),
        entry='753b8',scratch_inputs='suffix defines each scratch register before consumption',
        saved_register_or_stack_bytes_host_written=False,original_signed_lr_proof=proof)
    return value,receipt


def restore(args,*,expected_pc=B+0x75634):
    """Restore the new sparse output on its explicitly bound new base."""
    saved=json.loads(args.checkpoint.read_text())
    meta=saved['loader_restore']
    base=resolve_reference(args.checkpoint,meta['base_checkpoint'],meta.get('base_checkpoint_format'))
    physical=resolve_reference(args.checkpoint,saved['ram']['path'],saved['ram'].get('path_format'))
    p,old,base_saved=restore_base(SimpleNamespace(artifact_root=args.artifact_root,checkpoint=base))
    if (physical!=(base.parent/base_saved['ram']['path']).resolve()or
        saved['ram']['base_sha256']!=base_saved['ram']['sha256']):
        raise ValueError('sparse overlay physical-base binding mismatch')
    for row in saved['ram']['overlays']:
        value=bytes.fromhex(row['bytes']);off=row['offset'];p.backing.data[off:off+len(value)]=value
    spec=saved['separate_storage'][0]
    p.backing.storages[0]['data'][:]=(args.checkpoint.parent/spec['path']).read_bytes()
    dt=(args.checkpoint.parent/saved['loader_layout']['runtime_dt']).read_bytes()
    backing=ProjectedLoaderView(p.backing,int(saved['loader_layout']['dt_address'],16),dt,'new source-derived LAB runtime DT')
    backing.loader['provenance']='new source-derived LAB memory-map plus original template length-bit projection'
    p.backing=backing;p.domain.backing=backing;p.memory.backing=backing;p.memory.memory.backing=backing
    p.state.clear();p.state.update(read_frame(saved['frame']))
    p.context.clear();p.context.update(copy.deepcopy(saved['execution_context']))
    p.bank_arch.stack_context=copy.deepcopy(saved['stack_banks'])
    p.token.clear();p.token.update(copy.deepcopy(saved['fetch_token']))
    old.pipeline_arch.pipeline.clear();old.pipeline_arch.pipeline.update(copy.deepcopy(saved['pipeline']))
    p.finite.requests[:]=copy.deepcopy(saved['finite_requests'])
    for name,value in saved['maintenance'].items():setattr(old,name,copy.deepcopy(value))
    arch=install(p,old)
    for attr,key in (('genter_state','genter_state'),('cpu_context','cpu_register_context'),
        ('counter_context','counter_context'),('counter_state','counter_state')):setattr(arch,attr,copy.deepcopy(saved[key]))
    meta=saved['loader_layout'];arch.ctrr_context=copy.deepcopy(meta['ctrr_context'])
    arch.ctrr_registers=copy.deepcopy(meta['ctrr_registers']);arch.loader_maintenance=copy.deepcopy(meta['maintenance'])
    if expected_pc is not None and p.state['pc']!=expected_pc:raise ValueError('unexpected loader checkpoint PC')
    return p,arch,saved


def produce(args):
    out=args.out;out.mkdir(parents=True,exist_ok=False)
    p,old,saved=restore_base(args);arch=install(p,old)
    initial_frame=copy.deepcopy(p.state);consumer,frame_proof=counter_frame(p,saved,initial_frame)
    physical_before=bytes(p.backing.data)
    template=args.device_tree.read_bytes();capacity=align(len(template))
    description=layout(args.artifact_root,args.trustcache,capacity,guest_base=args.guest_base,
        capacity=args.capacity,physical_base=args.physical_base)
    dt,nodes,projected=runtime_dt(template,description['memory_map'])
    (out/'runtime.dtb').write_bytes(dt);(out/'layout.json').write_text(json.dumps(description,indent=2)+'\n')
    backing=ProjectedLoaderView(p.backing,B+0x410000,dt,str(out/'runtime.dtb'))
    backing.loader['provenance']='new source-derived LAB memory-map plus original template length-bit projection'
    p.backing=backing;p.domain.backing=backing;p.memory.backing=backing;p.memory.memory.backing=backing
    backing.write(0,B+0x582b8,(B+0x410000).to_bytes(8,'little')+len(dt).to_bytes(4,'little'))
    def enter(pc,sp):
        p.state.update(pc=pc,sp=sp);p.bank_arch.stack_context['sp_banks']['SP_EL0']=sp
        arch.genter_state['worlds']['SPTM']['sp_el0']=sp
    phases=[]
    enter(B+0x73694,B+0x3d9000)
    report,_,_=run_target(p,arch,'actual72924-DT-publication',boundary=B+0x73698);phases.append(report)
    enter(ENTRY,B+0x3d8000)
    arch.ctrr_context=dict(complete=True,provenance='LAB',semantics='pinned-m1n1-shadow-mask-low12',hardware_protection=False)
    report,_,events=run_target(p,arch,'actual74db0-and-complete76524',boundary=B+0x74efc);phases.append(report)
    produced=[backing.integer(address)for address in FIELDS]
    p.state.clear();p.state.update(consumer);enter(B+0x753b8,consumer['sp'])
    report,_,_=run_target(p,arch,'actual753b8-range-validation',expected=(B+0x75634,
        'NEED_NEXT_COUNTER_SETUP_ARCHITECTURE_SAMPLE_s3_0_c11_c8_2'));phases.append(report)
    delta=overlays(physical_before,backing.data)
    (out/'continued.stack.bin').write_bytes(backing.storages[0]['data'])
    checkpoint=copy.deepcopy(saved)
    checkpoint.update(frame=p.state,execution_context=p.context,stack_banks=p.bank_arch.stack_context,
        fetch_token=p.token,pipeline=arch.pipeline_arch.pipeline,finite_requests=p.finite.requests,genter_state=arch.genter_state,
        cpu_register_context=arch.cpu_context,counter_context=arch.counter_context,counter_state=arch.counter_state,
        ram=dict(format='immutable-PA-backing-plus-ordered-byte-overlays',base=saved['ram']['base'],
            path=relative_reference(out/'continued.json',args.checkpoint.parent/saved['ram']['path']),
            path_format=REFERENCE_FORMAT,size=saved['ram']['size'],
            base_sha256=saved['ram']['sha256'],overlays=delta),
        separate_storage=[dict(name='caller-stack',virtual=hex(backing.storages[0]['virtual']),path='continued.stack.bin',
            size=len(backing.storages[0]['data']),provenance='LAB-caller-stack')])
    checkpoint['maintenance'].update(local_epoch=arch.local_epoch,window=arch.window)
    checkpoint['loader_layout']=dict(layout='layout.json',runtime_dt='runtime.dtb',dt_address=hex(B+0x410000),
        ctrr_context=arch.ctrr_context,ctrr_registers=arch.ctrr_registers,maintenance=arch.loader_maintenance,
        stop=report['stop'],next_loader_input=description['next_required_input'])
    checkpoint['loader_restore']=dict(provenance='NEW LAB function-entry ABI',
        base_checkpoint=relative_reference(out/'continued.json',args.checkpoint),base_checkpoint_format=REFERENCE_FORMAT,
        base_binding='newly produced overlay with explicit base SHA256; historical overlay unused',
        counter_frame_proof=frame_proof,real_boot_boundary='890b0 missing loader attrs; original TTBR publication unexecuted')
    (out/'continued.json').write_text(json.dumps(jsonable(checkpoint),indent=2)+'\n')
    receipt=dict(result='PRODUCED',provenance='NEW LAB function-entry ABI',source_pin=PIN,base=saved['ram'],
        input_checkpoint=str(args.checkpoint),allocation_abi=description['allocation_abi'],
        layout_rows=len(description['rows']),layout_used=description['used'],next_loader_input=description['next_required_input'],
        runtime_dt_size=len(dt),template_length_bits_projected=len(projected),phases=phases,
        component_input=dict(bootargs_dt_pair_address=hex(B+0x582b8),dt_address=hex(B+0x410000),dt_length=len(dt),
            provenance='explicit original LAB loader BootArgs input, consumed by target72924'),
        protected_range_fields=[hex(x)for x in produced],ctrr_registers=arch.ctrr_registers,
        new_overlay_rows=len(delta),new_overlay_bytes=sum(len(bytes.fromhex(row['bytes']))for row in delta),
        physical_backing_copies=0,finite_requests_before=len(saved['finite_requests']),finite_requests_after=len(p.finite.requests),
        counter_frame_proof=frame_proof,old_overlay_used=False,old_raw_or_c_checks_run=False,
        ttbr_transition_executed=False,stop=report['stop'])
    (out/'production-receipt.json').write_text(json.dumps(jsonable(receipt),indent=2)+'\n')
    print(json.dumps(dict(result='PRODUCED',output=str(out),stop=report['stop'],overlay_bytes=receipt['new_overlay_bytes'])))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-root',required=True,type=Path)
    parser.add_argument('--checkpoint',type=Path)
    parser.add_argument('--out',type=Path)
    parser.add_argument('--device-tree',type=Path)
    parser.add_argument('--trustcache',type=Path)
    parser.add_argument('--guest-base',type=lambda x:int(x,0),default=0x810000000)
    parser.add_argument('--physical-base',type=lambda x:int(x,0),default=0x800000000)
    parser.add_argument('--capacity',type=lambda x:int(x,0),default=0x20000000)
    args=parser.parse_args()
    args.checkpoint=args.checkpoint or args.artifact_root/'runs/rebuilt-sptm-boot-base/continued.json'
    args.out=args.out or args.artifact_root/'runs/rebuilt-sptm-loader-layout'
    args.device_tree=args.device_tree or args.artifact_root/'firmware/DeviceTree.j717ap.im4p.payload'
    args.trustcache=args.trustcache or args.artifact_root/'firmware/090-92050-098.dmg.trustcache'
    try:produce(args)
    except BaseException:
        if args.out.exists():(args.out/'failure.txt').write_text(traceback.format_exc())
        raise


if __name__=='__main__':main()
