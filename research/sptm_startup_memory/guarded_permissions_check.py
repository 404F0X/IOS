"""Only the new guarded suffix and next actual caller, on preserved PA RAM."""
import argparse,copy,ctypes as C,json,subprocess,sys,traceback
from datetime import datetime,timezone
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from research.sptm_startup_memory.genter_check import restore as restore_saved
from research.sptm_startup_memory.guarded_permissions import GuardedPermissionsArch,B,ENTRY,BOUNDARY,resume_component
from research.sptm_startup_memory.guarded_permissions_words import WORDS
from research.sptm_startup_memory.guarded_permissions_oracle import original
from research.sptm_startup_memory.mapped_view_check import state_json,beats
from research.sptm_startup_memory.cpu_caller_check import Frame,c_frame,c_output
from research.sptm.owner_pac import qarma,OwnerPACArch,authenticate48
U=C.c_uint64
Write=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,U)
PAC=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,C.POINTER(U))
class Services(C.Structure):_fields_=[('context',C.c_void_p),('write',Write),('pac',PAC)]
class State(C.Structure):
    _fields_=[(n,U)for n in('pperm','uperm','config','pstate','sp0','sp1','isb','tlbi','dsb','ic')]+[('view',(C.c_uint8*4)*16)]

def restore(a,*,expected_pc=ENTRY):
    p,old,saved=restore_saved(a,expected_pc=expected_pc)
    arch=GuardedPermissionsArch(old.provider,p.bank_arch,p.memory,p.state,key_b=old.key_b,key_a=old.key_a,
        cpu_context=old.cpu_context,finite=p.finite,pipeline_arch=old.pipeline_arch,
        scope_inventory=old.scope_inventory,cold_inventory=old.cold_inventory,control_context=old.control_context,
        genter_context=old.genter_context,permission_context=copy.deepcopy(saved.get('guarded_permission_context')))
    for n in('local_epoch','window','last_dsb','completed_requests','layout_dmb','unmap_window','control_bank',
            'control_operation','control_window','control_request_ids','genter_state','genter_done'):
        setattr(arch,n,copy.deepcopy(getattr(old,n)))
    arch.permission_state=copy.deepcopy(saved.get('guarded_permission_state'));p.route.a=arch;arch.token=p.token
    receipt=saved.get('guarded_permissions',{}).get('new_75300_pac')
    if receipt is not None:
        assert int(receipt['sign_pc'],16)==B+0x75300
        signed=int(receipt['signed_lr'],16);modifier=int(receipt['modifier'],16)
        key=arch.key_b;target,ok=authenticate48(signed,modifier,key['key_lo'],key['key_hi'],algorithm=key['algorithm'],version=key['version'])
        assert ok and target==B+0x74fac
        signer=OwnerPACArch(arch.provider,p.memory,p.state,config=key)
        signer.SIGN_PC=B+0x75300;signer.SITES={B+0x75300:WORDS[0x75300][0]}
        signer.active_context=copy.deepcopy(signer._context(p.state['pc']))
        arch.local_signers[B+0x75300]=[signer]
    return p,arch,saved

def lab_context():
    return dict(complete=True,provenance='LAB',semantics='m1n1-locked-handler-finite-permission-view',
        host_hypervisor_lock_held=True,hardware_access_enforcement=False,
        permission_backend='all-16-indices-EL-GL-RWX-view-no-shadow-TTBR-publication',
        instruction_cache=dict(complete=True,scope='issuer-PE-only',valid_lines=[],pending_fills=[],completion='empty-inventory-synchronous'),
        mmu_on='component-PA-backed-view-only')

def readable(out,initial,bank,gstate,banks,stack,stack_base,key):
    so=out/'guarded_permissions.so';subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(so),
        str(Path(__file__).with_name('guarded_permissions.c'))],check=True)
    lib=C.CDLL(str(so));lib.sptm_guarded_permissions.argtypes=[U,C.POINTER(Frame),C.POINTER(State),C.POINTER(Services),C.c_int]
    f=c_frame(initial);q=State();q.pperm=bank['sprr_pperm_el1'];q.uperm=bank['sprr_uperm_el0'];q.config=bank['sprr_config_el1']
    q.pstate=gstate['physical_pstate'];q.sp0=banks['sp_banks']['SP_EL0'];q.sp1=banks['sp_banks']['SP_EL1']
    data=bytearray(stack);effects=[];errors=[]
    @Write
    def write(ctx,pc,address,value):
        off=address-stack_base
        if not 0<=off<=len(data)-8:errors.append('C write outside separate LAB stack');return -1
        v=value.to_bytes(8,'little');data[off:off+8]=v;effects.append(['w',pc,address,v.hex()]);return 0
    @PAC
    def sign(ctx,pointer,modifier,target):
        target[0]=qarma.sign_canonical48(pointer,modifier,key['key_lo'],key['key_hi'],algorithm=key['algorithm'],version=key['version']);return 0
    services=Services(None,write,sign);before=(bytes(f),bytes(q),bytes(data))
    assert lib.sptm_guarded_permissions(B,C.byref(f),C.byref(q),C.byref(services),0)==1
    assert (bytes(f),bytes(q),bytes(data))==before
    assert lib.sptm_guarded_permissions(B,C.byref(f),C.byref(q),C.byref(services),1)==3 and not errors
    return c_output(f),q,bytes(data),effects

def run(a,out):
    p,arch,saved=restore(a);initial=copy.deepcopy(p.state);physical=bytes(p.backing.data);stack=bytes(p.backing.storages[0]['data'])
    context=copy.deepcopy(p.context);bank=copy.deepcopy(arch.control_bank);gstate=copy.deepcopy(arch.genter_state)
    banks=copy.deepcopy(p.bank_arch.stack_context);epoch=arch.local_epoch;requests=copy.deepcopy(p.finite.requests)
    sys.path.insert(0,str(ROOT/'research/txm_sptm_panic'));from panic_target import images,image_read
    source=images(a.artifact_root)
    for off,(word,text)in WORDS.items():assert image_read(source,B+off,4)==word.to_bytes(4,'little')
    try:resume_component(p.route,p.token)
    except Exception as exc:assert getattr(exc,'pc',None)==ENTRY and exc.why=='NEED_EXPLICIT_M1N1_GUARDED_PERMISSION_COMPONENT'
    else:raise AssertionError('default architecture must stop')
    assert p.state==initial and arch.control_bank==bank and arch.permission_state is None
    assert arch.genter_state==gstate and p.finite.requests==requests and arch.local_epoch==epoch
    assert bytes(p.backing.data)==physical and bytes(p.backing.storages[0]['data'])==stack
    arch.permission_context=lab_context();first=len(p.domain.events)
    (out/'entry.json').write_text(json.dumps(state_json(initial),indent=2)+'\n')
    (out/'component-abi.json').write_text(json.dumps(arch.permission_context,indent=2)+'\n')
    try:resume_component(p.route,p.token)
    except Exception as exc:
        assert getattr(exc,'pc',None)==BOUNDARY and exc.why=='NEED_EXPLICIT_APPLE_REGISTER_S3_1_C15_C1_5_SEMANTICS'
        stop=dict(pc=hex(BOUNDARY),word=hex(WORDS[BOUNDARY-B][0]),reason=exc.why)
    else:raise AssertionError('new Apple architecture write must stop')
    raw=original(physical,stack,initial,p.backing.abi,bank,gstate,banks,arch.key_b,arch.code_words,BOUNDARY)
    assert raw['frame']=={k:p.state[k]for k in raw['frame']}and raw['bank']==arch.control_bank
    assert raw['banks']==p.bank_arch.stack_context and raw['gstate']==arch.genter_state
    assert raw['physical']==physical==bytes(p.backing.data)and raw['stack']==bytes(p.backing.storages[0]['data'])
    assert raw['view']==arch.permission_state['view']and arch.permission_state['rebuilds']==1
    assert p.context==context and arch.genter_state['mmu_el20']==gstate['mmu_el20']
    assert arch.genter_state['worlds']['XNU']==gstate['worlds']['XNU']
    assert p.finite.requests[:-1]==requests and arch.permission_state['completed_tlbi']==[68]
    assert arch.permission_state['pending_tlbi']is None and arch.permission_state['ic_requests'][0]['status']=='completed'
    assert arch.local_epoch==epoch+1 and p.state['pstate_sp']==0 and p.state['active_sp_bank']=='SP_EL0'and p.state['pan']==0
    f,q,cstack,ceffects=readable(out,initial,bank,gstate,banks,stack,p.backing.storages[0]['virtual'],arch.key_b)
    assert f==raw['frame']and cstack==raw['stack']and beats(ceffects)==beats(raw['effects'])
    assert(q.config,q.pperm,q.pstate,q.sp0,q.sp1)==(arch.control_bank['sprr_config_el1'],arch.control_bank['sprr_pperm_el1'],
        arch.genter_state['physical_pstate'],p.bank_arch.stack_context['sp_banks']['SP_EL0'],p.bank_arch.stack_context['sp_banks']['SP_EL1'])
    assert(q.isb,q.tlbi,q.dsb,q.ic)==(1,1,1,1)
    assert [list(row)for row in q.view]==[[r[n]for n in('el_kernel','el_user','gl_kernel','gl_user')]for r in raw['view']]
    (out/'continued.physical.bin').write_bytes(p.backing.data);(out/'continued.stack.bin').write_bytes(p.backing.storages[0]['data'])
    for n in('frame-proof.json','frame-evidence.json'):(out/n).write_bytes((a.checkpoint.parent/n).read_bytes())
    checkpoint=copy.deepcopy(saved);checkpoint.update(frame=state_json(p.state),execution_context=p.context,stack_banks=p.bank_arch.stack_context,
        fetch_token=p.token,pipeline=arch.pipeline_arch.pipeline,finite_requests=p.finite.requests,genter_state=arch.genter_state,
        gxf_control_bank=arch.control_bank,guarded_permission_context=arch.permission_context,guarded_permission_state=arch.permission_state)
    checkpoint['maintenance'].update(local_epoch=arch.local_epoch,window=arch.window)
    checkpoint['guarded_permissions']=dict(source_checkpoint=str(a.checkpoint),stop=stop,
        semantic_backend='fixed m1n1 finite RWX view; not M4 enforcement',ttbr_transition_executed=False,
        new_75300_pac=dict(sign_pc=hex(B+0x75300),modifier=hex(initial['sp']),signed_lr=hex(p.state['x'][30])))
    (out/'continued.json').write_text(json.dumps(checkpoint,indent=2)+'\n')
    (out/'service-trace.json').write_text(json.dumps([e for e in p.domain.events[first:]if e['kind'].startswith('guarded-')],indent=2)+'\n')
    (out/'original-trace.json').write_text(json.dumps(dict(trace=raw['trace'],visited=[hex(x)for x in raw['visited']],effects=raw['effects']),indent=2)+'\n')
    (out/'permission-view.json').write_text(json.dumps(raw['view'],indent=2)+'\n')
    checks=dict(result='PASS',new_executed_words=len(raw['visited']),bound_words=len(WORDS),default_missing_abi_stop=hex(ENTRY),
        full_frame_pa_stack_register_bank_exception_banks_match_original=True,independent_c_frame_permission_view_stack_effects_match=True,
        sprr_config=hex(q.config),sprr_pperm=hex(q.pperm),permission_rebuilds=1,hardware_access_enforcement=False,
        local_tlbi_request=68,ic_iallu_complete_empty_inventory=True,fetch_epoch=[epoch,arch.local_epoch],
        real_ret_6b880_to='74fa4',real_bl_74fa8_to='75300',sp_bank=p.state['active_sp_bank'],sp=hex(p.state['sp']),
        new_pacibsp_signed_lr=hex(p.state['x'][30]),stack_effects=len(raw['effects']),stop=stop,
        old_6_45_65_paths_replayed=False,real_boot_boundary='890b0 missing loader; original TTBR publication unexecuted')
    (out/'checks.json').write_text(json.dumps(checks,indent=2)+'\n');print(json.dumps(dict(output=str(out),**checks)))

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--artifact-root',type=Path,required=True)
    parser.add_argument('--checkpoint',type=Path,default=ROOT/'runs/sptm-genter/20261210T104738.551659Z/continued.json')
    a=parser.parse_args();out=ROOT/'runs/sptm-guarded-permissions'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ');out.mkdir(parents=True)
    (out/'experiment.json').write_text(json.dumps(dict(hypothesis='locked in pinned MMU handler is the host hypervisor lock; finite EL/GL permission views plus explicit cold maintenance complete the real guarded suffix and caller',
        expected='default strict6b84c; LAB completes through real RET6b880/BL75300 and prologue to next unknown Apple MSR75318; original/C Frame and stack agree',
        reject='permission storage treated as hardware access approval; host TTBR publication; old paths replayed'),indent=2)+'\n')
    try:run(a,out)
    except BaseException:(out/'failure.txt').write_text(traceback.format_exc());raise
