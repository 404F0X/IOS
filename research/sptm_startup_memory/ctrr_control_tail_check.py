"""Single new75760..real74fac return; original words and independent C."""
import argparse,copy,ctypes as C,hashlib,json,os,subprocess,sys
from pathlib import Path
from datetime import datetime,timezone
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from research.sptm import startup
from research.sptm.owner_pac import authenticate48
from research.recovery.sptm_boot_base import jsonable
from research.recovery.sptm_loader_restore import relative_reference,REFERENCE_FORMAT
from research.sptm_startup_memory.ctrr_control_check import restore as restore_previous
from research.sptm_startup_memory.ctrr_range_oracle import original
from research.sptm_startup_memory.counter_setup import synchronize_component_pstate
from research.sptm_startup_memory.ctrr_control_tail import B,ENTRY,RETURN,SITES,ISB,PIN,install,lab_context
U=C.c_uint64
class Bank(C.Structure):
    _fields_=[(n,U)for n in('unnamed_c8_5','pmcr1_gl1','gxf_enter','sptm_vbar','gxf_config')]+[('writes',C.c_uint32),('isb',C.c_uint32)]
class Frame(C.Structure):_fields_=[('x',U*31),('sp',U),('pc',U),('nzcv',U)]
AUTH=C.CFUNCTYPE(C.c_int,U,U,C.POINTER(U))


def restore(args,*,expected_pc=RETURN):
    """Portable zero-target restore of this suffix's same backing/banks/PAC."""
    p,old,saved=restore_previous(args,expected_pc=expected_pc)
    meta=saved['ctrr_control_tail'];arch=install(p,old,meta['context'])
    arch.ctrr_control_tail_state=copy.deepcopy(meta['state'])
    arch.control_bank=copy.deepcopy(saved['gxf_control_bank'])
    if meta['returned_to_actual_caller']:
        arch.local_signers[B+0x75300]=[]
    return p,arch,saved


def rebase(checkpoint,source,destination):
    def ref(value):return relative_reference(destination,source.parent/value)
    for row in checkpoint['separate_storage']:row['path']=ref(row['path'])
    for key in('runtime_dt','layout'):checkpoint['loader_layout'][key]=ref(checkpoint['loader_layout'][key])
    checkpoint['ram']['path']=ref(checkpoint['ram']['path']);checkpoint['ram']['path_format']=REFERENCE_FORMAT
    checkpoint['loader_restore']['base_checkpoint']=ref(checkpoint['loader_restore']['base_checkpoint'])
    checkpoint['loader_restore']['base_checkpoint_format']=REFERENCE_FORMAT
    checkpoint['ctrr_control']['source_checkpoint']=ref(checkpoint['ctrr_control']['source_checkpoint'])


def run(args):
    out=args.out;out.mkdir(parents=True,exist_ok=False)
    p,old,saved=restore_previous(args);arch=install(p,old)
    initial=copy.deepcopy(p.state);physical=bytes(p.backing.data);stack=bytes(p.backing.storages[0]['data'])
    initial_genter=copy.deepcopy(arch.genter_state);initial_control=copy.deepcopy(arch.control_bank)
    initial_requests=copy.deepcopy(p.finite.requests);epoch=arch.local_epoch
    assert initial['pc']==ENTRY and initial['x'][8]==0x3030000ffff00
    try:startup.execute(p.route,p.token,ENTRY-B,limit=1)
    except Exception as exc:
        assert getattr(exc,'pc',None)==ENTRY and exc.why=='NEED_EXPLICIT_PINNED_M1N1_ENUMERATED_CONTROL_WRITE_CONTEXT'
        default_stop=exc.why
    else:raise AssertionError('native control write needs explicit source contract')
    assert p.state==initial and arch.ctrr_control_tail_state is None
    arch.ctrr_control_tail_context=lab_context(p)
    result=startup.execute(p.route,p.token,ENTRY-B,return_pc=RETURN,limit=100)
    synchronize_component_pstate(arch)
    q=arch.ctrr_control_tail_state
    assert result==dict(status='RETURNED',pc=RETURN)and q['write_index']==5 and q['isb']
    assert not arch.local_signers[B+0x75300]
    assert arch.ctrr_control_state==saved['ctrr_control']['state']
    assert p.finite.requests==initial_requests
    assert bytes(p.backing.data)==physical and bytes(p.backing.storages[0]['data'])==stack
    assert arch.local_epoch==epoch+1 and p.token['epoch']==arch.pipeline_arch.pipeline['epoch']==arch.local_epoch
    so=out/'ctrr_control_tail.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(so),
        str(Path(__file__).with_name('ctrr_control_tail.c'))],check=True,env=dict(os.environ,TMPDIR=str(out)))
    c=C.CDLL(str(so));c.ctrr_tail_write.argtypes=[C.POINTER(Bank),U,C.c_uint32,U]
    c.ctrr_tail_isb.argtypes=[C.POINTER(Bank),U,C.c_uint32]
    c.ctrr_tail_run.argtypes=[C.POINTER(Bank),C.POINTER(Frame),C.c_void_p,U,C.c_size_t,AUTH]
    def bank():return Bank(0,0,initial_control['gxf_enter_el1'],
        initial_genter['worlds']['SPTM']['exception']['vbar'],initial_control['gxf_config_el1'],0,0)
    rawbank=bank();seen=[]
    def architecture(u,pc,word,text,reg):
        if pc in SITES:
            value=u.reg_read(reg('x'+str(word&31)))
            assert c.ctrr_tail_write(C.byref(rawbank),pc,word,value)==0
            seen.append(dict(pc=pc,value=value))
        elif pc==ISB:assert c.ctrr_tail_isb(C.byref(rawbank),pc,word)==0
        else:return False
        u.reg_write(reg('pc'),pc+4);return True
    dt=(args.checkpoint.parent/saved['loader_layout']['runtime_dt']).read_bytes()
    raw=original(physical,stack,initial,p.backing.abi,arch.key_b,B+0x410000,dt,arch.code_words,RETURN,architecture=architecture)
    assert raw['frame']=={k:p.state[k]for k in raw['frame']}
    assert raw['physical']==physical and raw['stack']==stack and not raw['writes']
    assert seen==[dict(pc=row['pc'],value=row['value'])for row in q['writes']]
    key=arch.key_b;auth_calls=[]
    @AUTH
    def authenticate(signed_lr,sp,target):
        value,ok=authenticate48(signed_lr,sp,key['key_lo'],key['key_hi'],algorithm=key['algorithm'],version=key['version'])
        if not ok:return -1
        target[0]=value;auth_calls.append(dict(signed_lr=signed_lr,sp=sp,target=value));return 0
    cbank=bank();cf=Frame((U*31)(*initial['x']),initial['sp'],initial['pc'],initial['nzcv'])
    buf=C.create_string_buffer(stack)
    assert c.ctrr_tail_run(C.byref(cbank),C.byref(cf),buf,p.backing.abi['lab_stack']['virtual'],len(stack),authenticate)==0
    assert dict(x=list(cf.x),sp=cf.sp,pc=cf.pc,nzcv=cf.nzcv)=={k:p.state[k]for k in('x','sp','pc','nzcv')}
    assert bytes(cbank)==bytes(rawbank)and len(auth_calls)==1
    for field,cfield in zip(('raw_s3_6_c15_c8_5','pmcr1_gl1','gxf_enter_el1','sptm_vbar_gl1','active_mmu_gxf_config'),
                           ('unnamed_c8_5','pmcr1_gl1','gxf_enter','sptm_vbar','gxf_config')):
        assert q[field]==getattr(cbank,cfield)
    assert arch.genter_state['current']==initial_genter['current']
    expected_genter=copy.deepcopy(initial_genter)
    expected_genter['worlds']['SPTM']['exception']['vbar']=B+0x64000
    if initial['active_sp_bank']=='SP_EL0':expected_genter['worlds']['SPTM']['sp_el0']=cf.sp
    else:expected_genter['worlds']['SPTM']['exception']['sp']=cf.sp
    assert arch.genter_state==expected_genter
    expected_control=dict(initial_control,gxf_enter_el1=B+0x603f8,gxf_config_el1=0x2d)
    assert arch.control_bank==expected_control
    checkpoint=copy.deepcopy(saved)
    checkpoint.update(frame=p.state,stack_banks=p.bank_arch.stack_context,genter_state=arch.genter_state,
        gxf_control_bank=arch.control_bank,fetch_token=p.token,pipeline=arch.pipeline_arch.pipeline)
    checkpoint['maintenance'].update(local_epoch=arch.local_epoch,window=arch.window)
    rebase(checkpoint,args.checkpoint,out/'continued.json')
    checkpoint['ctrr_control_tail']=dict(context=arch.ctrr_control_tail_context,state=q,
        returned_to_actual_caller=True,return_pc=RETURN,
        source_checkpoint=relative_reference(out/'continued.json',args.checkpoint),
        provenance='LAB pinned-m1n1 finite VREG storage projection; original75300 PAC frame retained')
    (out/'continued.json').write_text(json.dumps(jsonable(checkpoint),indent=2)+'\n')
    pins={}
    source=args.artifact_root/'runs/sptm-ctrr-control-source'
    for name in('src_hv_hv_sprr.c','src_hv_hv_sprr.h','proxyclient_m1n1_hv_sprr.py','proxyclient_m1n1_apple_regs.json'):
        file=source/name;pins[name]=dict(bytes=file.stat().st_size,sha256=hashlib.sha256(file.read_bytes()).hexdigest())
    checks=dict(result='PASS',entry=hex(ENTRY),actual_return=hex(RETURN),new_target_instructions=len(raw['visited']),
        visited=[hex(pc)for pc in raw['visited']],default_native_stop=default_stop,
        original_full_frame_physical_stack_match=True,independent_c_semantic_bank_frame_match=True,
        real_saved_LR_authenticated=auth_calls,register_writes=q['writes'],isb_epoch_increment=1,
        physical_bytes_written=0,stack_bytes_written=0,new_finite_requests=0,physical_payloads_copied=0,
        source_pin=PIN,source_pins=pins,source_contract={
            'unnamed_encoding':'hv_sprr.h:314; hv/sprr.py:290,331..334; hv_sprr.c:1791..1798 shadow fallback',
            'PMCR1_GL1':'hv_sprr.h:265; hv/sprr.py:241; hv_sprr.c:1791..1798 shadow fallback',
            'GXF_ENTER_VBAR':'hv_sprr.c:1439..1445,1610..1622,1640,1647 named storage',
            'GXF_CONFIG':'hv_sprr.c:1459..1466,1489,1530..1587 active MMU field, no additional GXF case'},
        hardware_counter_permission_world_effects=False,ttbr_transition_executed=False,
        real_boot_boundary='890b0 loader/TTBR gap remains',next_boundary='real74fac enclosing caller, not executed')
    # Zero target instructions: prove the portable output retains the produced banks.
    resume_args=argparse.Namespace(artifact_root=args.artifact_root,checkpoint=out/'continued.json')
    rp,ra,rs=restore(resume_args)
    assert rp.state==p.state and ra.ctrr_control_tail_state==q and ra.control_bank==arch.control_bank
    assert ra.genter_state==arch.genter_state and ra.local_epoch==arch.local_epoch
    assert not ra.local_signers[B+0x75300]
    checks.update(zero_target_restore='PASS',restore_target_instructions=0)
    (out/'checks.json').write_text(json.dumps(jsonable(checks),indent=2)+'\n')
    print(json.dumps(dict(output=str(out),result='PASS',new_target_instructions=len(raw['visited']),return_pc=hex(RETURN),zero_target_restore='PASS')))


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--artifact-root',required=True,type=Path)
    parser.add_argument('--checkpoint',type=Path);parser.add_argument('--out',type=Path)
    a=parser.parse_args();a.checkpoint=a.checkpoint or a.artifact_root/'runs/sptm-ctrr-control-20261210T193809.690424Z/continued.json'
    a.out=a.out or a.artifact_root/'runs'/('sptm-ctrr-control-tail-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ'))
    run(a)

