"""New GENTER/guarded CPU-pointer writer only, from the accepted checkpoint."""
import argparse,copy,ctypes as C,json,subprocess,sys,traceback
from datetime import datetime,timezone
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from research.sptm_startup_memory.gxf_control_check import restore as restore_saved
from research.sptm_startup_memory.genter import GenterArch,B,ENTRY,TARGET,BOUNDARY,PAC_MASK,EXCEPTION_FIELDS
from research.sptm_startup_memory.genter_words import WORDS
from research.sptm_startup_memory.genter_oracle import original
from research.sptm_startup_memory.mapped_view_check import state_json
from research.sptm_startup_memory.cpu_caller_check import Frame,c_frame,c_output
from research.sptm_startup_memory.boot_layout import resume

U=C.c_uint64
class ExceptionBank(C.Structure):_fields_=[(key,U)for key in EXCEPTION_FIELDS]
class Context(C.Structure):
    _fields_=[('xnu',ExceptionBank),('sptm',ExceptionBank)]+[(key,U)for key in
        ('physical_pstate','sctlr','apctl','effective_pac_mask','tpidr_gl2','target')]


def restore(a,*,expected_pc=ENTRY):
    p,old,saved=restore_saved(a,expected_pc=expected_pc)
    arch=GenterArch(old.provider,p.bank_arch,p.memory,p.state,key_b=old.key_b,key_a=old.key_a,
        cpu_context=old.cpu_context,finite=p.finite,pipeline_arch=old.pipeline_arch,
        scope_inventory=old.scope_inventory,cold_inventory=old.cold_inventory,
        control_context=old.control_context,genter_context=copy.deepcopy(saved.get('genter_context')))
    for name in('local_epoch','window','last_dsb','completed_requests','layout_dmb','unmap_window',
            'control_bank','control_operation','control_window','control_request_ids'):
        setattr(arch,name,copy.deepcopy(getattr(old,name)))
    arch.genter_state=copy.deepcopy(saved.get('genter_state'));arch.genter_done=saved.get('genter_done',False)
    p.route.a=arch;arch.token=p.token;return p,arch,saved


def lab_context(p,arch):
    # All zeroed exception fields and unlisted PSTATE bits are explicit LAB
    # samples, not inferred hardware. Inactive XNU data is retained, never read.
    exc=lambda sp:dict.fromkeys(EXCEPTION_FIELDS,0)|dict(sp=sp)
    return dict(complete=True,provenance=dict(kind='LAB',description=
        'explicit already-guarded source; inactive XNU exception samples zero; PSTATE other bits zero; SCTLR PAC enabled/APCTL zero samples'),
        semantics='pinned-m1n1-already-guarded-component',current='SPTM',
        worlds=dict(SPTM=dict(mmu='mmu_el20',sp_el0=p.bank_arch.stack_context['sp_banks']['SP_EL0'],exception=exc(p.state['sp'])),
            XNU=dict(mmu='mmu_el20',sp_el0=0,exception=exc(0))),
        mmu_el20=dict(mapping=copy.deepcopy(p.backing.abi),ttbr_transition_executed=False,sctlr=PAC_MASK,apctl=0,
            pac_keys=dict(APIA=copy.deepcopy(arch.key_a),APIB=copy.deepcopy(arch.key_b),APDA=None,APDB=None,APGA=None)),
        physical_pstate=(p.state['nzcv']<<28)|p.state['daif']|5,tpidr_gl2=p.context['cpu_data_pointer'])


def readable(out,initial,context):
    so=out/'genter.so';subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
        '-o',str(so),str(Path(__file__).with_name('genter.c'))],check=True)
    lib=C.CDLL(str(so));lib.sptm_genter.argtypes=[U,C.POINTER(Frame),C.POINTER(Context),C.c_int]
    m=context['mmu_el20'];e=lambda n:ExceptionBank(*[context['worlds'][n]['exception'][k]for k in EXCEPTION_FIELDS])
    c=Context(e('XNU'),e('SPTM'),context['physical_pstate'],m['sctlr'],m['apctl'],0,context['tpidr_gl2'],TARGET)
    f=c_frame(initial);before=(bytes(f),bytes(c))
    assert lib.sptm_genter(B,C.byref(f),C.byref(c),0)==1 and (bytes(f),bytes(c))==before
    assert lib.sptm_genter(B,C.byref(f),C.byref(c),1)==3
    return c_output(f),c


def run(a,out):
    p,arch,saved=restore(a);initial=copy.deepcopy(p.state);initial_context=copy.deepcopy(p.context)
    physical=bytes(p.backing.data);stack=bytes(p.backing.storages[0]['data']);epoch=arch.local_epoch
    finite=copy.deepcopy((p.finite.entries,p.finite.accesses,p.finite.requests));bank=copy.deepcopy(arch.control_bank)
    sys.path.insert(0,str(ROOT/'research/txm_sptm_panic'));from panic_target import images,image_read
    source=images(a.artifact_root)
    for off,(word,text)in WORDS.items():assert image_read(source,B+off,4)==word.to_bytes(4,'little')
    first=len(p.domain.events)
    try:arch.enter(ENTRY,0x00201420)
    except Exception as exc:assert getattr(exc,'pc',None)==ENTRY and exc.why=='NEED_EXPLICIT_GENTER_WORLD_MMU_PAC_CONTEXT'
    else:raise AssertionError('missing architecture input must stop')
    assert p.state==initial and p.context==initial_context and arch.genter_state is None and arch.local_epoch==epoch
    assert bytes(p.backing.data)==physical and bytes(p.backing.storages[0]['data'])==stack
    context=lab_context(p,arch);arch.genter_context=copy.deepcopy(context)
    (out/'component-abi.json').write_text(json.dumps(context,indent=2)+'\n')
    (out/'entry.json').write_text(json.dumps(state_json(initial),indent=2)+'\n')
    arch.enter(ENTRY,0x00201420)
    assert p.state['pc']==TARGET and p.state['sp']==initial['sp'] and p.state['x']==initial['x']
    (out/'after-genter.json').write_text(json.dumps(dict(frame=state_json(p.state),architecture=arch.genter_state),indent=2)+'\n')
    try:resume(p.route,p.token,limit=100)
    except Exception as exc:
        assert getattr(exc,'pc',None)==BOUNDARY and exc.why=='NEED_GUARDED_LOCKED_SPRR_PERMISSION_WRITE_CONTEXT'
        stop=dict(pc=hex(BOUNDARY),word=hex(WORDS[BOUNDARY-B][0]),reason=exc.why)
    else:raise AssertionError('next guarded permission write needs its own semantics')
    raw=original(physical,stack,initial,p.backing.abi,context,arch.code_words,BOUNDARY)
    assert raw['frame']=={k:p.state[k]for k in raw['frame']}
    assert raw['model']==arch.genter_state and not raw['effects']
    assert raw['physical']==physical==bytes(p.backing.data)and raw['stack']==stack==bytes(p.backing.storages[0]['data'])
    assert finite==(p.finite.entries,p.finite.accesses,p.finite.requests)and arch.control_bank==bank
    assert raw['model']['worlds']['XNU']==context['worlds']['XNU']
    assert raw['model']['mmu_el20']==context['mmu_el20'] and arch.key_a==context['mmu_el20']['pac_keys']['APIA']
    assert arch.key_b==context['mmu_el20']['pac_keys']['APIB'] and arch.local_epoch==epoch+1
    events=p.domain.events[first:];semantic=[e for e in events if e['kind']in('genter-component-transfer','genter-tpidr-gl2-published')]
    assert len(semantic)==2 and semantic[0]['saved_return_pc']==raw['trace'][0]['link_pc']
    assert semantic[0]['saved_pstate']==raw['trace'][0]['link_pstate'] and semantic[1]['value']==raw['trace'][1]['value']
    f,c=readable(out,initial,context);assert f==raw['frame']
    for n,ce in(('XNU',c.xnu),('SPTM',c.sptm)):
        assert {k:getattr(ce,k)for k in EXCEPTION_FIELDS}==raw['model']['worlds'][n]['exception']
    assert(c.physical_pstate,c.effective_pac_mask,c.tpidr_gl2)==tuple(raw['model'][k]for k in('physical_pstate','effective_pac_mask','tpidr_gl2'))
    for name in('frame-proof.json','frame-evidence.json'):(out/name).write_bytes((a.checkpoint.parent/name).read_bytes())
    (out/'continued.physical.bin').write_bytes(p.backing.data);(out/'continued.stack.bin').write_bytes(p.backing.storages[0]['data'])
    checkpoint=copy.deepcopy(saved);checkpoint.update(frame=state_json(p.state),execution_context=p.context,
        stack_banks=p.bank_arch.stack_context,fetch_token=p.token,pipeline=arch.pipeline_arch.pipeline,
        genter_context=context,genter_state=arch.genter_state,genter_done=True)
    checkpoint['maintenance']['local_epoch']=arch.local_epoch
    checkpoint['genter']=dict(source_checkpoint=str(a.checkpoint),stop=stop,mmu_and_world_switched=False,
        model='fixed m1n1 already-guarded branch; explicit LAB state',ttbr_transition_executed=False)
    (out/'continued.json').write_text(json.dumps(checkpoint,indent=2)+'\n')
    (out/'service-trace.json').write_text(json.dumps(semantic,indent=2)+'\n')
    (out/'original-trace.json').write_text(json.dumps(dict(trace=raw['trace'],visited=[hex(v)for v in raw['visited']],mappings=raw['mappings']),indent=2)+'\n')
    checks=dict(result='PASS',new_executed_words=len(raw['visited']),original_bound_words=len(WORDS),
        missing_input_stop=hex(ENTRY),missing_input_frame_storage_and_architecture_unchanged=True,
        full_frame_exception_banks_pstate_pac_mask_tpidr_match_raw_and_c=True,
        mmu_view_pac_keys_and_inactive_world_preserved=True,
        source_already_guarded=True,world_switch_executed=False,mmu_switch_executed=False,
        saved_return_pc=hex(c.sptm.elr),saved_return_pstate=hex(c.sptm.spsr),esr=hex(c.sptm.esr),
        physical_pstate=hex(c.physical_pstate),tpidr_gl2=hex(c.tpidr_gl2),next_x0=hex(p.state['x'][0]),
        sp_unchanged=True,physical_and_stack_unchanged=True,finite_inventory_unchanged=True,
        fetch_epoch=[epoch,arch.local_epoch],old_45_word_path_rerun=False,stop=stop,
        real_boot_boundary='890b0 missing loader attributes; TTBR block unexecuted')
    (out/'checks.json').write_text(json.dumps(checks,indent=2)+'\n');print(json.dumps(dict(output=str(out),**checks)))


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--artifact-root',type=Path,required=True)
    parser.add_argument('--checkpoint',type=Path,default=ROOT/'runs/sptm-gxf-control/20261210T103735.307332Z/continued.json')
    a=parser.parse_args();out=ROOT/'runs/sptm-genter'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ');out.mkdir(parents=True)
    (out/'experiment.json').write_text(json.dumps(dict(hypothesis=
        'the saved already-guarded component follows the no-world-switch branch of pinned hv_gxf_genter and target6b838 publishes TPIDR_GL2',
        expected='default exact stop; explicit LAB exception/PAC bank saves next-PC/virtual PSTATE/ESR then actual MSR+MOVK reach next guarded SPRR permission boundary',
        reject='GENTER as PC-only jump; fabricated XNU->SPTM switch/SP/key bank; host TTBR publication or loader values; old45 words replay'),indent=2)+'\n')
    try:run(a,out)
    except BaseException:(out/'failure.txt').write_text(traceback.format_exc());raise
