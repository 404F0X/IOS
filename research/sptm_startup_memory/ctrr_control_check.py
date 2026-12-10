"""One new75634 continuation, independent original words and readable C bank."""
import argparse,copy,ctypes as C,hashlib,json,os,plistlib,struct,subprocess,sys
from pathlib import Path
from datetime import datetime,timezone
from types import SimpleNamespace
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from research.recovery.sptm_loader_restore import restore as restore_loader,relative_reference,REFERENCE_FORMAT
from research.recovery.sptm_boot_base import jsonable
from research.sptm import startup
from research.sptm_startup_memory.counter_setup import synchronize_component_pstate
from research.sptm_startup_memory.ctrr_range_oracle import original
from research.sptm_startup_memory.ctrr_range import FIELDS
from research.sptm_startup_memory.ctrr_control import (B,ENTRY,BOUNDARY,READ_SITES,SOURCE_REGISTERS,
    install,lab_context)
from research.sptm_startup_memory.loader_layout import PIN
from research.sptm_startup_memory.device_tree import project_template
U=C.c_uint64
class Bank(C.Structure):_fields_=[('control',U*6),('ranges',(U*2)*6)]


def evidence(args,out):
    sys.path.insert(0,str(ROOT/'research/txm_sptm_panic'))
    from panic_target import images
    matches=[]
    for raw,parsed in images(args.artifact_root):
        rows=[]
        for segment in parsed['segments']:
            if 'TEXT_EXEC'not in segment['name']:continue
            for off in range(segment['fileoff'],segment['fileoff']+segment['filesize'],4):
                word=struct.unpack_from('<I',raw,off)[0]
                if word&0xffffffe0 in(0xd538b840,0xd518b840):
                    rows.append(dict(pc=hex(int(segment['vmaddr'],16)+off-segment['fileoff']),
                        word=hex(word),direction='read'if word&0x200000 else'write'))
        matches.append(dict(uuid=parsed['uuid'],control_accesses=rows))
    manifest=plistlib.loads((args.artifact_root/'vm-vfs-upl/evidence/target/BuildManifest.plist').read_bytes())
    identity=next(i for i in manifest['BuildIdentities']if i['Info']['DeviceClass']=='j717ap'and i['Info'].get('RestoreBehavior')=='Erase')
    boot={k:v['Info']['Path']for k,v in identity['Manifest'].items()
        if k in('LLB','iBoot','iBEC','iBSS')and'Path'in v.get('Info',{})}
    _,_,dt_nodes=project_template((args.artifact_root/'firmware/DeviceTree.j717ap.im4p.payload').read_bytes())
    named_dt_controls=[dict(node=path,property=key)for path,props in dt_nodes.items()for key in props
        if any(token in key.lower()for token in('ctrr','ctxr'))]
    source=args.artifact_root/'runs/sptm-ctrr-control-source'
    pins={p.name:dict(bytes=p.stat().st_size,sha256=hashlib.sha256(p.read_bytes()).hexdigest())
          for p in source.iterdir()if p.is_file()}
    data=dict(commit=PIN,target_access_scan=matches,build=manifest['ProductBuildVersion'],j717ap_boot_members=boot,
        literal_ctrr_ctxr_dt_property_names=named_dt_controls,
        source_pins=pins,source_urls=[f'https://github.com/AsahiLinux/m1n1/blob/{PIN}/src/hv/hv_sprr.c#L177',
            f'https://github.com/AsahiLinux/m1n1/blob/{PIN}/src/hv/hv_sprr.c#L1713',
            f'https://github.com/AsahiLinux/m1n1/blob/{PIN}/src/cpu_regs.h#L843'],
        identity='S3_0_C11_C8_2 = pinned ACC_CTRR_C_CTL_EL2',
        native_source='No direct MSR writer in target SPTM/TXM executable text; external preexisting hardware/firmware bank',
        software_source='hv_sprr_init(SPTM_EMULATION) -> sprr_init_cpu; explicit LAB protection-slot projection')
    (out/'source-evidence.json').write_text(json.dumps(data,indent=2)+'\n')


def restore(args,*,expected_pc=BOUNDARY):
    p,old,saved=restore_loader(args,expected_pc=expected_pc)
    arch=install(p,old,saved['ctrr_control']['context'])
    arch.ctrr_control_state=copy.deepcopy(saved['ctrr_control']['state'])
    return p,arch,saved


def run(args):
    out=args.out;out.mkdir(parents=True,exist_ok=False)
    p,old,saved=restore_loader(args);arch=install(p,old)
    initial=copy.deepcopy(p.state);physical=bytes(p.backing.data);stack=bytes(p.backing.storages[0]['data'])
    try:startup.execute(p.route,p.token,p.state['pc']-B,limit=1)
    except Exception as exc:
        assert getattr(exc,'pc',None)==ENTRY and exc.why=='NEED_EXPLICIT_PINNED_M1N1_ACC_CONTROL_CONTEXT'
    else:raise AssertionError('native missing context must stop at actual read')
    assert p.state==initial and bytes(p.backing.data)==physical and arch.ctrr_control_state is None
    arch.ctrr_control_context=lab_context(p);first=len(p.domain.events)
    try:startup.execute(p.route,p.token,p.state['pc']-B,limit=200)
    except Exception as exc:
        assert getattr(exc,'pc',None)==BOUNDARY and exc.why=='NEED_COUNTER_SETUP_ARCHITECTURE_WRITE_s3_6_c15_c8_5'
        stop=dict(pc=hex(BOUNDARY),reason=exc.why,register='S3_6_C15_C8_5',operand=hex(p.state['x'][8]))
    else:raise AssertionError('unimplemented raw control write must stop')
    finally:synchronize_component_pstate(arch)
    assert arch.ctrr_control_state['read_index']==18
    assert bytes(p.backing.data)==physical and bytes(p.backing.storages[0]['data'])==stack
    assert len(p.finite.requests)==len(saved['finite_requests'])
    so=out/'ctrr_control.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(so),
        str(Path(__file__).with_name('ctrr_control.c'))],check=True,env=dict(os.environ,TMPDIR=str(out)))
    c=C.CDLL(str(so));c.ctrr_control_init.argtypes=[C.POINTER(Bank),C.POINTER(U)]
    c.ctrr_control_read.argtypes=[C.POINTER(Bank),C.c_uint,C.c_uint,C.POINTER(U)]
    c.ctrr_control_validate.argtypes=[C.POINTER(Bank),C.POINTER(U)]
    bank=Bank();ranges=(U*12)(*(arch.ctrr_registers[name]for pair in SOURCE_REGISTERS for name in pair))
    c.ctrr_control_init(C.byref(bank),ranges)
    bounds=(U*12)(*(p.backing.integer(address)for address in FIELDS))
    assert c.ctrr_control_validate(C.byref(bank),bounds)==18
    independent=[]
    def architecture(u,pc,word,text,reg):
        if pc not in READ_SITES:return False
        group,field=READ_SITES[pc];value=U()
        assert c.ctrr_control_read(C.byref(bank),group,field,C.byref(value))==0
        independent.append(dict(pc=pc,value=value.value))
        u.reg_write(reg('x'+str(word&31)),value.value);u.reg_write(reg('pc'),pc+4)
        return True
    dt=(args.checkpoint.parent/saved['loader_layout']['runtime_dt']).read_bytes()
    raw=original(physical,stack,initial,p.backing.abi,arch.key_b,B+0x410000,dt,arch.code_words,BOUNDARY,architecture=architecture)
    assert raw['frame']=={key:p.state[key]for key in raw['frame']}
    assert raw['physical']==physical and raw['stack']==stack and not raw['writes']
    assert independent==[dict(pc=row['pc'],value=row['value'])for row in arch.ctrr_control_state['reads']]
    checkpoint=copy.deepcopy(saved)
    checkpoint.update(frame=p.state,stack_banks=p.bank_arch.stack_context,genter_state=arch.genter_state)
    # Resolve every active inherited reference before moving the checkpoint.
    for row in checkpoint['separate_storage']:
        row['path']=relative_reference(out/'continued.json',args.checkpoint.parent/row['path'])
    for key in ('runtime_dt','layout'):
        checkpoint['loader_layout'][key]=relative_reference(out/'continued.json',args.checkpoint.parent/saved['loader_layout'][key])
    checkpoint['ram']['path']=relative_reference(out/'continued.json',args.checkpoint.parent/saved['ram']['path'])
    checkpoint['ram']['path_format']=REFERENCE_FORMAT
    checkpoint['loader_restore']['base_checkpoint']=relative_reference(out/'continued.json',
        args.checkpoint.parent/saved['loader_restore']['base_checkpoint'])
    checkpoint['loader_restore']['base_checkpoint_format']=REFERENCE_FORMAT
    checkpoint['ctrr_control']=dict(context=arch.ctrr_control_context,state=arch.ctrr_control_state,stop=stop,
        provenance='new explicit pinned-m1n1 LAB function-suffix ABI; no native M4 read sample',
        source_checkpoint=relative_reference(out/'continued.json',args.checkpoint))
    (out/'continued.json').write_text(json.dumps(jsonable(checkpoint),indent=2)+'\n')
    checks=dict(result='PASS',provenance='LAB pinned-m1n1 software control initializer and aliases',
        new_target_instructions=len(raw['visited']),source_initialized_controls=[hex(v)for v in arch.ctrr_control_state['controls']],
        source_control_reads=18,range_values_from_prior_target76524=True,
        original_full_frame_physical_stack_match=True,independent_c_init_alias_reads_and_semantic_validation=True,
        default_native_stop=hex(ENTRY),stop=stop,physical_bytes_written=0,stack_bytes_written=0,
        new_finite_requests=0,ttbr_transition_executed=False,real_boot_boundary='890b0 loader/TTBR gap remains',
        physical_and_stack_payloads_copied=0,reads=arch.ctrr_control_state['reads'])
    (out/'checks.json').write_text(json.dumps(jsonable(checks),indent=2)+'\n')
    evidence(args,out)
    print(json.dumps(dict(output=str(out),result='PASS',instructions=len(raw['visited']),stop=stop)))


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--artifact-root',required=True,type=Path)
    parser.add_argument('--checkpoint',type=Path);parser.add_argument('--out',type=Path)
    a=parser.parse_args();a.checkpoint=a.checkpoint or a.artifact_root/'runs/rebuilt-sptm-loader-layout/continued.json'
    a.out=a.out or a.artifact_root/'runs'/('sptm-ctrr-control-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ'))
    run(a)
