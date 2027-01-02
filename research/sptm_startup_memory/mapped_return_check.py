"""Only the new restored88770 epilogue and actual next hardware caller."""
import argparse,copy,ctypes as C,json,subprocess,sys,traceback
from datetime import datetime,timezone
from pathlib import Path
from types import SimpleNamespace
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from research.sptm_startup_memory.cpu_stack_check import prepare
from research.sptm_startup_memory.mapped_view import PABackedMappedView,B
from research.sptm_startup_memory.mapped_view_check import original_mapped,beats,state_json,state_read
from research.sptm_startup_memory.mapped_return import MappedReturnArch,ENTRY,RETURN,HARDWARE,SIGN
from research.sptm_startup_memory.mapped_return_words import WORDS
from research.sptm_startup_memory.boot_layout import resume
from research.sptm_startup_memory.cpu_caller_check import Frame,c_frame,c_output
from research.sptm.owner_pac import authenticate48

U=C.c_uint64
Read=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,C.c_void_p,U)
Authenticate=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,U,C.POINTER(U))
class Services(C.Structure):_fields_=[('context',C.c_void_p),('read',Read),('authenticate',Authenticate)]


def restore(a,*,expected_pc=B+0x89a8c):
    saved=json.loads(a.checkpoint.read_text());source=Path(saved['mapped_view']['source_checkpoint'])
    p,old,_=prepare(SimpleNamespace(artifact_root=a.artifact_root,checkpoint=source))
    abi=saved['mapped_view_abi'];spec=saved['separate_storage'][0]
    backing=PABackedMappedView((a.checkpoint.parent/saved['ram']['path']).read_bytes(),abi,
        [dict(name=spec['name'],virtual=int(spec['virtual'],16),provenance='LAB-caller-stack',
            data=bytearray((a.checkpoint.parent/spec['path']).read_bytes()))])
    p.backing=backing;p.domain.backing=backing;p.memory.backing=backing;p.memory.memory.backing=backing
    p.state.clear();p.state.update(state_read(saved['frame']))
    p.context.clear();p.context.update(copy.deepcopy(saved['execution_context']))
    p.bank_arch.stack_context=copy.deepcopy(saved['stack_banks'])
    p.token.clear();p.token.update(copy.deepcopy(saved['fetch_token']))
    for name,attribute in(('finite_context','context'),('finite_entries','entries'),
            ('finite_accesses','accesses'),('finite_requests','requests')):
        destination=getattr(p.finite,attribute)
        if isinstance(destination,dict):destination.clear();destination.update(copy.deepcopy(saved[name]))
        else:destination[:]=copy.deepcopy(saved[name])
    old.pipeline_arch.pipeline.clear();old.pipeline_arch.pipeline.update(copy.deepcopy(saved['pipeline']))
    arch=MappedReturnArch(old.provider,p.bank_arch,p.memory,p.state,key_b=old.key_b,key_a=old.key_a,
        cpu_context=copy.deepcopy(saved['cpu_register_context']),finite=p.finite,pipeline_arch=old.pipeline_arch,
        scope_inventory=old.scope_inventory,cold_inventory=copy.deepcopy(saved['cold_inventory']))
    for name in('local_epoch','window','last_dsb','completed_requests','layout_dmb','unmap_window'):
        setattr(arch,name,copy.deepcopy(saved['maintenance'][name]))
    p.route.a=arch;arch.token=p.token
    if expected_pc is not None:assert p.state['pc']==expected_pc
    return p,arch,saved


def make_proof(a,p):
    directory=a.layout_checkpoint.parent
    entry=json.loads((directory/'layout-metadata-root-producer-entry.json').read_text())
    effects=json.loads((directory/'layout-metadata-root-producer-raw-effects.json').read_text())
    assert entry['pc']==SIGN and entry['x'][30]==RETURN
    receipts=[dict(pc=pc,address=address,bytes=q)for kind,pc,address,q in effects
        if kind=='w'and B+0x88778<=pc<=B+0x8878c]
    frame_sp=entry['sp']-0xb0
    previous=json.loads((a.checkpoint.parent/'explicit-cold-consumer-raw-effects.json').read_text())
    misaligned=[dict(pc=hex(pc),address=hex(address),bytes=q)for kind,pc,address,q in previous
        if kind=='r'and pc==ENTRY]
    assert len(misaligned)==2 and int(misaligned[0]['address'],16)==p.state['sp']-0x10
    proof=dict(complete=True,entry_sp=entry['sp'],entry_lr=entry['x'][30],frame_sp=frame_sp,
        source_entry=str(directory/'layout-metadata-root-producer-entry.json'),receipts=receipts,
        first_misaligned_load=misaligned)
    inspection=[dict(row,preserved=p.backing.read(0,row['address'],8).hex()==row['bytes'])for row in receipts]
    assert len(inspection)==12 and all(r['preserved']for r in inspection)
    evidence=dict(original_entry_sp=hex(entry['sp']),original_frame_sp=hex(frame_sp),
        preserved_original_save_slots=inspection,current_sp_after_wrong_epilogue=hex(p.state['sp']),
        inherited_diagnostic_sp=hex(p.state['sp']-0xb0),diagnostic_depth='0x70',
        diagnostic_stack_writers=[dict(pc='7285c',operation='sub sp,sp,#0x50'),
            dict(pc='94a48',operation='sub sp,sp,#0x20')],
        first_misaligned_epilogue_load=misaligned,correct_first_pair_address=hex(frame_sp+0xa0),
        saved_area_write_conflict=False,source_entry=proof['source_entry'],
        source_receipts=str(directory/'layout-metadata-root-producer-raw-effects.json'))
    return proof,evidence


def readable(out,p,arch,initial):
    so=out/'mapped_return.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(so),
        str(Path(__file__).with_name('mapped_return.c'))],check=True)
    lib=C.CDLL(str(so));lib.sptm_mapped_return.argtypes=[C.POINTER(Services),U,C.POINTER(Frame),C.POINTER(U)]
    effects=[];auth=[];errors=[]
    @Read
    def read(ctx,pc,address,dst,n):
        try:data=p.backing.read(pc,address,n)
        except Exception as exc:errors.append(str(exc));return -1
        C.memmove(dst,data,n);effects.append(['r',pc,address,data.hex()]);return 0
    @Authenticate
    def authenticate(ctx,pc,pointer,modifier,target):
        if pc!=B+0x89a8c:errors.append('wrong auth PC');return -1
        value,ok=authenticate48(pointer,modifier,arch.key_b['key_lo'],arch.key_b['key_hi'],
            algorithm=arch.key_b['algorithm'],version=arch.key_b['version'])
        if not ok:errors.append('authentication failure');return -1
        target[0]=value;auth.append(dict(pc=hex(pc),modifier=hex(modifier),target=hex(value)));return 0
    services=Services(None,read,authenticate);frame=c_frame(initial);stop=U()
    rc=lib.sptm_mapped_return(C.byref(services),B,C.byref(frame),C.byref(stop))
    assert rc==1 and stop.value==HARDWARE and not errors
    return c_output(frame),effects,auth


def run(a,out):
    p,arch,saved=restore(a);proof,evidence=make_proof(a,p)
    physical=bytes(p.backing.data);stack=bytes(p.backing.storages[0]['data']);before=copy.deepcopy(p.state)
    sys.path.insert(0,str(ROOT/'research/txm_sptm_panic'))
    from panic_target import images,image_read
    source=images(a.artifact_root)
    for off,(word,text)in WORDS.items():assert image_read(source,B+off,4)==word.to_bytes(4,'little')
    try:arch.admit_produced_frame(None)
    except Exception as exc:assert getattr(exc,'why',None)=='NEED_EXPLICIT_MAPPED_RETURN_COMPONENT_FRAME'
    else:raise AssertionError('missing preserved-frame ABI must stop')
    assert p.state==before and bytes(p.backing.data)==physical and bytes(p.backing.storages[0]['data'])==stack
    arch.admit_produced_frame(proof)
    assert p.state['x'][29:]==before['x'][29:]and bytes(p.backing.data)==physical and bytes(p.backing.storages[0]['data'])==stack
    initial=copy.deepcopy(p.state);first=len(p.domain.events)
    (out/'entry.json').write_text(json.dumps(state_json(initial),indent=2)+'\n')
    (out/'frame-proof.json').write_text(json.dumps(proof,indent=2)+'\n')
    (out/'frame-evidence.json').write_text(json.dumps(evidence,indent=2)+'\n')
    try:resume(p.route,p.token,limit=100)
    except Exception as exc:
        assert getattr(exc,'pc',None)in(HARDWARE,HARDWARE-B)
        assert getattr(exc,'why',None)=='NEED_EXPLICIT_GXF_CONTROL_WRITE_SERVICE'
        stop=dict(pc=hex(HARDWARE),reason=exc.why,register='s3_6_c15_c1_0',value=hex(p.state['x'][0]))
    else:raise AssertionError('hardware write service must remain strict')
    (out/'native-stop.json').write_text(json.dumps(dict(stop=stop,frame=state_json(p.state)),indent=2)+'\n')
    data,stack_data,frame,effects,visited,mappings=original_mapped(physical,stack,initial,p.backing.abi,
        arch.key_b,arch.key_a,arch.code_words,HARDWARE)
    assert {k:p.state[k]for k in frame}==frame
    assert data==physical==bytes(p.backing.data)and stack_data==stack==bytes(p.backing.storages[0]['data'])
    native=[['w'if e['kind']=='write'else'r',e['pc'],e['address'],e['value']]
        for e in p.domain.events[first:]if e['kind']in('read','write','completed-acquire')and e['pc']!=e['address']]
    assert beats(native)==beats(effects)
    cframe,ceffects,cauth=readable(out,p,arch,initial)
    assert cframe==frame and ceffects==effects and len(visited)==13
    assert not arch.local_signers[SIGN]and p.state['sp']==proof['entry_sp']
    returned=[e for e in p.domain.events[first:]if e['kind']=='startup-pac-authenticated'and e['entry']==SIGN]
    assert len(returned)==1 and returned[0]['target']==RETURN and returned[0]['modifier']==proof['entry_sp']
    (out/'raw-effects.json').write_text(json.dumps(effects)+'\n')
    (out/'visited-pcs.json').write_text(json.dumps([hex(pc)for pc in visited])+'\n')
    (out/'oracle-mappings.json').write_text(json.dumps(mappings)+'\n')
    (out/'continued.physical.bin').write_bytes(p.backing.data)
    (out/'continued.stack.bin').write_bytes(p.backing.storages[0]['data'])
    checkpoint=copy.deepcopy(saved);checkpoint.update(frame=state_json(p.state),
        execution_context=p.context,stack_banks=p.bank_arch.stack_context,
        mapped_return=dict(source_checkpoint=str(a.checkpoint),source_layout_checkpoint=str(a.layout_checkpoint),
            component_frame_proof='frame-proof.json',return_pc=hex(RETURN),entry_sp=hex(proof['entry_sp']),
            prologue_reexecuted=False,saved_register_bytes_written=False,authenticated=True,stop=stop))
    (out/'continued.json').write_text(json.dumps(checkpoint,indent=2)+'\n')
    checks=dict(result='PASS',new_cases=1,source_checkpoint=str(a.checkpoint),reused_original_prologue_receipts=True,
        old_65_allocations_or_maintenance_rerun=False,executed_tail_words=len(visited),new_source_bound_words=len(WORDS),
        source_bound_full_next_function='6b7ac..6b834',frame_evidence='frame-evidence.json',
        full_frame_physical_separate_stack_ordered_bytes_equal=True,c_full_frame_ordered_reads_equal=True,
        physical_and_stack_unchanged=True,return_pc=hex(RETURN),return_sp=hex(proof['entry_sp']),
        original_saved_lr=hex(int.from_bytes(bytes.fromhex(proof['receipts'][-1]['bytes']),'little')),
        native_authenticated_return=returned[0],c_authentication=cauth,stop=stop,
        preserved_component_abis=['PA-backed-regional-storage','separate-LAB-caller-stack','complete-cold-stateless-cache'],
        real_boot_boundary='890b0 missing SPTM-ro;89384..893c8 TTBR block unexecuted')
    (out/'checks.json').write_text(json.dumps(checks,indent=2)+'\n')
    print(json.dumps(dict(result='PASS',output=str(out),executed_words=len(visited),return_pc=hex(RETURN),
        return_sp=hex(proof['entry_sp']),preserved_original_save_slots=12,ram_unchanged=True,stop=stop)))


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--artifact-root',type=Path,required=True)
    parser.add_argument('--checkpoint',type=Path,default=ROOT/'runs/sptm-mapped-view/20261210T101358.497415Z/continued.json')
    parser.add_argument('--layout-checkpoint',type=Path,default=ROOT/'runs/sptm-boot-layout/20261210T084833.120457Z/continued.json')
    a=parser.parse_args();out=ROOT/'runs/sptm-mapped-return'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ');out.mkdir(parents=True)
    (out/'experiment.json').write_text(json.dumps(dict(
        hypothesis='original88770 save area is intact; current tail inherited the0x70-deeper diagnostic SP, so explicit frame reconnection enables real RETAB',
        expected='all12 preserved save receipts authenticate actual74f90,8 epilogue words plus caller/GXF arithmetic stop at first real missing hardware service',
        reject='filled LR/FP, old RAM overlay, replayed65allocations or maintenance, fabricated GXF completion'),indent=2)+'\n')
    try:run(a,out)
    except BaseException:(out/'failure.txt').write_text(traceback.format_exc());raise
