"""Only the new SPRR/GXF control services and original caller continuation."""
import argparse,copy,ctypes as C,json,subprocess,sys,traceback
from datetime import datetime,timezone
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from research.sptm_startup_memory.mapped_return_check import restore as restore_saved
from research.sptm_startup_memory.mapped_view_check import state_json
from research.sptm_startup_memory.cpu_caller_check import Frame,c_frame,c_output
from research.sptm_startup_memory.gxf_control import GXFControlArch,B,ENTRY,GENTER,SITES,REGISTERS
from research.sptm_startup_memory.gxf_control_words import WORDS
from research.sptm_startup_memory.gxf_control_oracle import original
from research.sptm_startup_memory.boot_layout import resume

U=C.c_uint64
class Bank(C.Structure):_fields_=[('value',U*7)]
class Effect(C.Structure):_fields_=[('pc',U),('value',U),('access',C.c_uint32),('reg',C.c_uint32)]
class Result(C.Structure):
    _fields_=[('stop_pc',U)]+[(key,C.c_uint32)for key in('reason','writes','reads','tlbi','dsb','isb','effects')]+[('operations',Effect*8)]


def restore(a,*,expected_pc=ENTRY):
    p,old,saved=restore_saved(a,expected_pc=expected_pc)
    arch=GXFControlArch(old.provider,p.bank_arch,p.memory,p.state,key_b=old.key_b,key_a=old.key_a,
        cpu_context=old.cpu_context,finite=p.finite,pipeline_arch=old.pipeline_arch,
        scope_inventory=old.scope_inventory,cold_inventory=old.cold_inventory,
        control_context=copy.deepcopy(saved.get('gxf_control_context')))
    for name in('local_epoch','window','last_dsb','completed_requests','layout_dmb','unmap_window'):
        setattr(arch,name,copy.deepcopy(getattr(old,name)))
    for field in('control_bank','control_operation','control_window','control_request_ids'):
        if 'gxf_'+field in saved:setattr(arch,field,copy.deepcopy(saved['gxf_'+field]))
    p.route.a=arch;arch.token=p.token;return p,arch,saved


def readable(out,initial,registers):
    so=out/'gxf_control.so';subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
        '-o',str(so),str(Path(__file__).with_name('gxf_control.c'))],check=True)
    lib=C.CDLL(str(so));lib.sptm_gxf_control.argtypes=[U,C.POINTER(Frame),C.POINTER(Bank),C.c_uint32,C.POINTER(Result)]
    bank=Bank((U*7)(*[registers[name]for name in REGISTERS]));f=c_frame(initial);r=Result();bank_before=bytes(bank)
    assert lib.sptm_gxf_control(B,C.byref(f),C.byref(bank),0,C.byref(r))==1
    assert c_output(f)=={k:initial[k]for k in c_output(f)} and bytes(bank)==bank_before and r.reason==1 and r.stop_pc==ENTRY
    assert lib.sptm_gxf_control(B,C.byref(f),C.byref(bank),1,C.byref(r))==1
    assert r.reason==6 and r.stop_pc==GENTER
    effects=[dict(pc=hex(e.pc),kind='register',direction='write'if e.access else'read',register=REGISTERS[e.reg],
        value=hex(e.value),width=32 if e.reg==3 else 64)for e in r.operations[:r.effects]]
    result=dict(result='PASS',full_frame=True,full_register_bank=True,missing_abi_unchanged=True,
        register_writes=r.writes,register_reads=r.reads,tlbi=r.tlbi,dsb=r.dsb,isb=r.isb,stop=hex(r.stop_pc))
    return c_output(f),dict(zip(REGISTERS,bank.value)),effects,result


def compare_recorded(out):
    from research.sptm_startup_memory.mapped_view_check import state_read
    raw=json.loads((out/'raw-checks.json').read_text());saved=json.loads((out/'continued.json').read_text())
    initial=state_read(json.loads((out/'entry.json').read_text()))
    context=json.loads((out/'component-register-abi.json').read_text());trace=json.loads((out/'service-trace.json').read_text())
    cframe,cbank,ceffects,c=readable(out,initial,context['registers'])
    expected=state_read(saved['frame'])
    assert cframe=={k:expected[k]for k in cframe}and cbank==saved['gxf_control_bank']
    assert ceffects==[e for e in trace if e['kind']=='register']
    assert raw['executed_words']==45 and(c['register_writes'],c['register_reads'],c['tlbi'],c['dsb'],c['isb'])==(7,1,2,2,4)
    checks=dict(raw,result='PASS',c=c,c_compared_saved_native_without_target_replay=True)
    (out/'checks.json').write_text(json.dumps(checks,indent=2)+'\n')
    print(json.dumps(dict(result='PASS',output=str(out),executed_words=45,registers=checks['registers'],
        local_tlbi_requests=checks['local_tlbi_requests'],epoch=[checks['epoch_before'],checks['epoch_after']],
        physical_and_stack_unchanged=True,stop=checks['stop'])))


def run(a,out):
    p,arch,saved=restore(a);initial=copy.deepcopy(p.state);physical=bytes(p.backing.data)
    stack=bytes(p.backing.storages[0]['data']);first_requests=copy.deepcopy(p.finite.requests);epoch=arch.local_epoch
    sys.path.insert(0,str(ROOT/'research/txm_sptm_panic'))
    from panic_target import images,image_read
    source=images(a.artifact_root)
    for off,(word,text)in WORDS.items():assert image_read(source,B+off,4)==word.to_bytes(4,'little')
    try:resume(p.route,p.token,limit=2)
    except Exception as exc:
        assert getattr(exc,'pc',None)in(ENTRY,ENTRY-B)and getattr(exc,'why',None)=='NEED_EXPLICIT_SPRR_GXF_COMPONENT_BANK'
        missing=dict(pc=hex(ENTRY),reason=exc.why,frame_storage_and_inventory_unchanged=True)
    else:raise AssertionError('default absent M4/register-bank input must stop')
    assert p.state==initial and bytes(p.backing.data)==physical and bytes(p.backing.storages[0]['data'])==stack
    assert arch.control_bank is None and p.finite.requests==first_requests and arch.local_epoch==epoch
    # Every initial register is an explicitly declared LAB slot. The kernel
    # permission value is the sample the target compares; no device read is
    # inferred from the target's construction of the same comparison constant.
    control=dict(complete=True,world_bank=p.context['bank'],current_el=p.context['current_el'],
        guarded=p.context['guarded'],cpu_pointer=p.context['cpu_data_pointer'],
        storage_bank='LAB-selected-active-EL1-control-bank',semantics='register-storage-and-cold-local-maintenance',
        access_policy='LAB-listed-operations-accessible',tlbi_force_broadcast=False,
        provenance=dict(kind='LAB',description='explicit component register slots; PPERM sample matches the actual comparison; no M4 hardware/world/permission claim'),
        registers=dict(sprr_config_el1=1,sprr_uperm_el0=0,sprr_pperm_el1=0x2020a52a302afaf5,sprr_pmprr_el1=0,
            gxf_config_el1=1,gxf_abort_el1=0,gxf_enter_el1=0),operation_pcs=list(SITES))
    arch.control_context=copy.deepcopy(control);first=len(p.domain.events)
    (out/'entry.json').write_text(json.dumps(state_json(initial),indent=2)+'\n')
    (out/'component-register-abi.json').write_text(json.dumps(control,indent=2)+'\n')
    try:resume(p.route,p.token,limit=1000)
    except Exception as exc:
        assert getattr(exc,'pc',None)in(GENTER,GENTER-B)and getattr(exc,'why',None)=='NEED_EXPLICIT_GENTER_WORLD_MMU_PAC_CONTEXT'
        stop=dict(pc=hex(GENTER),word=hex(0x00201420),operation='GENTER #0',reason=exc.why)
    else:raise AssertionError('real world transition must stay a boundary')
    (out/'native-stop.json').write_text(json.dumps(dict(stop=stop,frame=state_json(p.state),registers=arch.control_bank),indent=2)+'\n')
    raw=original(physical,stack,initial,p.backing.abi,control,arch.code_words,GENTER,epoch,len(first_requests))
    assert {k:p.state[k]for k in raw['frame']}==raw['frame']
    assert raw['physical']==physical==bytes(p.backing.data)and raw['stack']==stack==bytes(p.backing.storages[0]['data'])
    assert not raw['effects']and arch.control_bank==raw['bank']and arch.local_epoch==raw['epoch']
    events=p.domain.events[first:];native=[]
    for e in events:
        if e['kind']=='sprr-gxf-component-register':
            native.append(dict(pc=hex(e['pc']),kind='register',direction=e['direction'],register=e['register'],value=hex(e['value']),width=e['width']*8))
        elif e['kind']=='sprr-gxf-local-tlbi':
            native.append(dict(pc=hex(e['pc']),kind='tlbi',operation=e['operation'],scope=e['scope'],invalidated=e['invalidated']))
        elif e['kind']=='sprr-gxf-component-barrier':native.append(dict(pc=hex(e['pc']),kind='barrier',operation=e['operation']))
    assert native==raw['trace']
    assert not[e for e in events if e['kind']in('read','write','completed-acquire')and e['pc']!=e['address']]
    assert p.finite.requests[:len(first_requests)]==first_requests and arch.control_request_ids==[66,67]
    assert all(r['status']=='completed'for r in p.finite.requests)
    (out/'service-trace.json').write_text(json.dumps(native,indent=2)+'\n')
    (out/'visited-pcs.json').write_text(json.dumps([hex(pc)for pc in raw['visited']])+'\n')
    (out/'oracle-mappings.json').write_text(json.dumps(raw['mappings'])+'\n')
    (out/'continued.physical.bin').write_bytes(p.backing.data);(out/'continued.stack.bin').write_bytes(p.backing.storages[0]['data'])
    for name in('frame-proof.json','frame-evidence.json'):
        (out/name).write_bytes((a.checkpoint.parent/name).read_bytes())
    checkpoint=copy.deepcopy(saved);checkpoint.update(frame=state_json(p.state),execution_context=p.context,
        stack_banks=p.bank_arch.stack_context,fetch_token=p.token,finite_context=p.finite.context,
        finite_entries=p.finite.entries,finite_accesses=p.finite.accesses,finite_requests=p.finite.requests,
        pipeline=arch.pipeline_arch.pipeline,
        maintenance=dict(local_epoch=arch.local_epoch,window=arch.window,last_dsb=arch.last_dsb,
            completed_requests=arch.completed_requests,layout_dmb=arch.layout_dmb,unmap_window=arch.unmap_window),
        gxf_control_context=arch.control_context,gxf_control_bank=arch.control_bank,
        gxf_control_operation=arch.control_operation,gxf_control_window=arch.control_window,
        gxf_control_request_ids=arch.control_request_ids,
        gxf_control=dict(source_checkpoint=str(a.checkpoint),entry=hex(ENTRY),stop=stop,
            register_service='component storage; known named fields recorded; M4 hardware effects unmodeled',
            full_6b7ac_return=hex(B+0x74f94),world_transition_executed=False,ttbr_transition_executed=False))
    (out/'continued.json').write_text(json.dumps(checkpoint,indent=2)+'\n')
    fields=dict(sprr_enable=bool(arch.control_bank['sprr_config_el1']&1),lock_config=bool(arch.control_bank['sprr_config_el1']&2),
        lock_perm=bool(arch.control_bank['sprr_config_el1']&0x10),lock_kernel_perm=bool(arch.control_bank['sprr_config_el1']&0x20),
        uninterpreted_config_bits=hex(arch.control_bank['sprr_config_el1']&~0x33),gxf_enable=bool(arch.control_bank['gxf_config_el1']&1))
    checks=dict(result='RAW_PASS',new_cases=1,executed_words=len(raw['visited']),new_bound_words=len(WORDS),
        source_checkpoint=str(a.checkpoint),missing_abi=missing,full_frame_register_bank_pa_stack_and_service_trace_equal=True,
        physical_and_lab_stack_unchanged=True,registers={k:hex(v)for k,v in arch.control_bank.items()},known_fields=fields,
        local_tlbi_requests=arch.control_request_ids,epoch_before=epoch,epoch_after=arch.local_epoch,
        old65_allocations_and13_return_words_rerun=False,original_prologue_evidence_preserved=True,stop=stop,
        current_world_unchanged=p.context==saved['execution_context'],real_boot_boundary='890b0 missing loader properties;89384..893c8 TTBR block unexecuted')
    (out/'raw-checks.json').write_text(json.dumps(checks,indent=2)+'\n')
    compare_recorded(out)


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--artifact-root',type=Path,required=True)
    parser.add_argument('--checkpoint',type=Path,default=ROOT/'runs/sptm-mapped-return/20261210T102337.233365Z/continued.json')
    parser.add_argument('--compare-recorded',type=Path)
    a=parser.parse_args()
    if a.compare_recorded:compare_recorded(a.compare_recorded);sys.exit(0)
    out=ROOT/'runs/sptm-gxf-control'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ');out.mkdir(parents=True)
    (out/'experiment.json').write_text(json.dumps(dict(
        hypothesis='an explicit selected SPRR/GXF register bank and cold local maintenance execute the complete6b7ac suffix and real caller to actual GENTER',
        expected='default absent bank stops6b7bc; LAB PPERM sample permits real poll exit;7 writes/1 read/2 localTLBI/2DSB/4ISB agree with raw/C; GENTER remains strict',
        reject='MSR-only PC skipping, inferred M4 permissions/TTBR/world transition, fabricated loader data, old65 allocations or13 return words rerun'),indent=2)+'\n')
    try:run(a,out)
    except BaseException:(out/'failure.txt').write_text(traceback.format_exc());raise
