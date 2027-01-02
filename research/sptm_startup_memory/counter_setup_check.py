"""One new75300 continuation; saved setup/allocation paths are not replayed."""
import argparse,copy,ctypes as C,json,subprocess,sys,traceback
from datetime import datetime,timezone
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from research.sptm_startup_memory.guarded_permissions_check import restore as restore_saved
from research.sptm_startup_memory.counter_setup import CounterSetupArch,B,ENTRY,BOUNDARY,resume_component
from research.sptm_startup_memory.counter_setup_words import WORDS
from research.sptm_startup_memory.counter_setup_oracle import original
from research.sptm_startup_memory.mapped_view_check import state_json,beats
from research.sptm_startup_memory.cpu_caller_check import Frame,c_frame,c_output
from research.sptm.owner_pac import qarma
U=C.c_uint64
Read=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,C.c_uint,C.POINTER(U))
Write=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,U)
PAC=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,C.POINTER(U))
class Services(C.Structure):_fields_=[('context',C.c_void_p),('read',Read),('write',Write),('pac',PAC)]
class Bank(C.Structure):_fields_=[(n,U)for n in('agt_el1','agt_el12','ttbr0','tpidr','isb','dsb','tlbi')]

def restore(a,*,expected_pc=ENTRY):
    p,old,saved=restore_saved(a,expected_pc=expected_pc)
    arch=CounterSetupArch(old.provider,p.bank_arch,p.memory,p.state,key_b=old.key_b,key_a=old.key_a,
        cpu_context=old.cpu_context,finite=p.finite,pipeline_arch=old.pipeline_arch,scope_inventory=old.scope_inventory,
        cold_inventory=old.cold_inventory,control_context=old.control_context,genter_context=old.genter_context,
        permission_context=old.permission_context,counter_context=copy.deepcopy(saved.get('counter_context')))
    for n in('local_epoch','window','last_dsb','completed_requests','layout_dmb','unmap_window','control_bank',
            'control_operation','control_window','control_request_ids','genter_state','genter_done','permission_state','local_signers'):
        setattr(arch,n,getattr(old,n))
    arch.counter_state=copy.deepcopy(saved.get('counter_state'));p.route.a=arch;arch.token=p.token
    return p,arch,saved

def readable(out,initial,physical,stack,stack_base,context,key,cpu):
    so=out/'counter_setup.so';subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(so),
        str(Path(__file__).with_name('counter_setup.c'))],check=True)
    lib=C.CDLL(str(so));lib.sptm_counter_setup.argtypes=[U,C.POINTER(Frame),C.POINTER(Bank),C.POINTER(Services),C.c_int]
    f=c_frame(initial);k=Bank(0,0,context['ttbr0_sample'],cpu['tpidr_el2'],0,0,0);data=bytearray(stack);effects=[];errors=[]
    @Read
    def read(ctx,pc,address,n,dst):
        # All new reads are in the first, unchanged low PA-backed region.
        off=address-B
        if not 0<=off<=0x140000-n:errors.append('read outside explicit first PA region');return -1
        q=physical[off:off+n];dst[0]=int.from_bytes(q,'little');effects.append(['r',pc,address,q.hex()]);return 0
    @Write
    def write(ctx,pc,address,value):
        off=address-stack_base
        if not 0<=off<=len(data)-8:errors.append('write outside independent LAB stack');return -1
        q=value.to_bytes(8,'little');data[off:off+8]=q;effects.append(['w',pc,address,q.hex()]);return 0
    @PAC
    def sign(ctx,pointer,modifier,target):
        target[0]=qarma.sign_canonical48(pointer,modifier,key['key_lo'],key['key_hi'],algorithm=key['algorithm'],version=key['version']);return 0
    services=Services(None,read,write,sign);before=(bytes(f),bytes(k),bytes(data))
    assert lib.sptm_counter_setup(B,C.byref(f),C.byref(k),C.byref(services),0)==1 and (bytes(f),bytes(k),bytes(data))==before
    assert lib.sptm_counter_setup(B,C.byref(f),C.byref(k),C.byref(services),1)==3 and not errors
    return c_output(f),k,bytes(data),effects

def run(a,out):
    p,arch,saved=restore(a);initial=copy.deepcopy(p.state);physical=bytes(p.backing.data);stack=bytes(p.backing.storages[0]['data'])
    gstate=copy.deepcopy(arch.genter_state);cpu=copy.deepcopy(arch.cpu_context);epoch=arch.local_epoch;requests=copy.deepcopy(p.finite.requests)
    sys.path.insert(0,str(ROOT/'research/txm_sptm_panic'));from panic_target import images,image_read
    source=images(a.artifact_root)
    for off,(word,text)in WORDS.items():assert image_read(source,B+off,4)==word.to_bytes(4,'little')
    try:resume_component(p.route,p.token)
    except Exception as exc:assert getattr(exc,'pc',None)==ENTRY and exc.why=='NEED_EXPLICIT_COUNTER_ROUTING_COMPONENT_CONTEXT'
    else:raise AssertionError('absent architecture must stop')
    assert p.state==initial and arch.counter_state is None and arch.local_epoch==epoch and p.finite.requests==requests
    assert bytes(p.backing.data)==physical and bytes(p.backing.storages[0]['data'])==stack
    context=dict(complete=True,provenance='LAB',semantics='pinned-m1n1-independent-shadow-slots-no-hardware-counter-effects',
        ttbr0_sample=int.from_bytes(physical[0x5bb38:0x5bb40],'little')&0xffffffffffff,
        read_samples=[dict(pc=B+0x753a0,word=WORDS[0x753a0][0],register='midr_el1',value=0)],
        cold_maintenance=dict(complete=True,valid_entries=[],outstanding_accesses=[]))
    arch.counter_context=copy.deepcopy(context);first=len(p.domain.events)
    (out/'component-abi.json').write_text(json.dumps(context,indent=2)+'\n');(out/'entry.json').write_text(json.dumps(state_json(initial),indent=2)+'\n')
    try:resume_component(p.route,p.token)
    except Exception as exc:
        assert getattr(exc,'pc',None)in(BOUNDARY,BOUNDARY-B)and exc.why=='NEED_LOCAL_DIAGNOSTIC_SERVICE_947D4'
        stop=dict(pc=hex(BOUNDARY),reason=exc.why)
    else:raise AssertionError('missing protected range must reach real diagnostic')
    raw=original(physical,stack,initial,p.backing.abi,arch.key_b,context,cpu,gstate,arch.code_words,BOUNDARY)
    assert raw['frame']=={k:p.state[k]for k in raw['frame']}and raw['registers']==arch.counter_state['registers']
    assert raw['physical']==physical==bytes(p.backing.data)and raw['stack']==bytes(p.backing.storages[0]['data'])
    assert arch.genter_state['mmu_el20']==gstate['mmu_el20']and arch.genter_state['worlds']['XNU']==gstate['worlds']['XNU']
    assert p.finite.requests[:-1]==requests and arch.counter_state['requests']==[69]and arch.counter_state['sample_index']==1
    assert arch.local_epoch==epoch+3 and arch.counter_state['tlbi']is None and not arch.window
    assert arch.genter_state['physical_pstate']>>28&15==p.state['nzcv']
    assert not[e for e in p.domain.events[first:]if e['kind']=='counter-setup-register-write'and e['register']=='ttbr0_el1']
    f,k,cstack,effects=readable(out,initial,physical,stack,p.backing.storages[0]['virtual'],context,arch.key_b,cpu)
    assert f==raw['frame']and cstack==raw['stack']and beats(effects)==beats(raw['effects'])
    assert(k.agt_el1,k.agt_el12,k.ttbr0,k.tpidr,k.isb,k.dsb,k.tlbi)==(3,3,context['ttbr0_sample'],initial['x'][0],3,2,1)
    assert initial['x'][0]==arch.cpu_context['tpidr_el2']
    # Persist raw data before composing the human-readable receipt.
    (out/'continued.physical.bin').write_bytes(p.backing.data);(out/'continued.stack.bin').write_bytes(p.backing.storages[0]['data'])
    for n in('frame-proof.json','frame-evidence.json'):(out/n).write_bytes((a.checkpoint.parent/n).read_bytes())
    checkpoint=copy.deepcopy(saved);checkpoint.update(frame=state_json(p.state),execution_context=p.context,stack_banks=p.bank_arch.stack_context,
        fetch_token=p.token,pipeline=arch.pipeline_arch.pipeline,finite_requests=p.finite.requests,genter_state=arch.genter_state,
        cpu_register_context=arch.cpu_context,counter_context=arch.counter_context,counter_state=arch.counter_state)
    checkpoint['maintenance'].update(local_epoch=arch.local_epoch,window=arch.window)
    checkpoint['counter_setup']=dict(source_checkpoint=str(a.checkpoint),stop=stop,ttbr_transition_executed=False,
        missing_producer_field=hex(B+0x58818),diagnostic='CTRR-C begin invalid: 0',
        lab_samples='prospective TTBR0 matches saved producer; discarded MIDR read=0; neither is a device measurement')
    (out/'continued.json').write_text(json.dumps(checkpoint,indent=2)+'\n')
    (out/'original-trace.json').write_text(json.dumps(dict(trace=raw['trace'],visited=[hex(x)for x in raw['visited']],effects=raw['effects']),indent=2)+'\n')
    (out/'service-trace.json').write_text(json.dumps([e for e in p.domain.events[first:]if e['kind'].startswith('counter-setup-')],indent=2)+'\n')
    checks=dict(result='PASS',new_executed_words=len(raw['visited']),bound_complete_function_words=len(WORDS)-8,diagnostic_wrapper_words=8,
        default_missing_abi_stops_at=hex(ENTRY),full_frame_ram_stack_register_bank_original_and_c_match=True,
        independent_original_PA_walk=True,agt_el1=3,agt_el12=3,agt_slots_independent=True,
        local_tlbi_request=69,isb=3,dsb_ish=1,dsb_nshnxs=1,fetch_epoch=[epoch,arch.local_epoch],
        actual_tpidr_el2=hex(k.tpidr),ttbr0_write_executed=False,discarded_midr_explicit_lab_sample=0,
        missing_protected_range=dict(address=hex(B+0x58818),value=0,name='CTRR-C begin',validation_pc=hex(B+0x753c4)),
        stop=stop,old_paths_replayed=False,real_boot_boundary='890b0 loader attrs and original TTBR publication remain unexecuted')
    (out/'checks.json').write_text(json.dumps(checks,indent=2)+'\n');print(json.dumps(dict(output=str(out),**checks)))

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--artifact-root',type=Path,required=True)
    parser.add_argument('--checkpoint',type=Path,default=ROOT/'runs/sptm-guarded-permissions/20261210T105408.244027Z/continued.json')
    a=parser.parse_args();out=ROOT/'runs/sptm-counter-setup'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ');out.mkdir(parents=True)
    (out/'experiment.json').write_text(json.dumps(dict(hypothesis='the complete75300 continuation uses separate m1n1 AGT shadow slots and real maintenance, then validates existing loader protection bounds',
        expected='default75318 strict; explicit LAB bank and discarded MIDR sample reach real zero CTRR-C begin diagnostic947d4 with original/C equality',
        reject='guessed protected bounds or hardware timebase; host TTBR install; replaying prior22/6/45/65 paths'),indent=2)+'\n')
    try:run(a,out)
    except BaseException:(out/'failure.txt').write_text(traceback.format_exc());raise
