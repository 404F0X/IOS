"""One new real range-input path; output references immutable physical backing."""
import argparse,copy,ctypes as C,json,os,subprocess,sys,traceback
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from research.sptm_startup_memory.counter_setup_check import restore as restore_saved
from research.sptm_startup_memory.counter_setup import resume_component
from research.sptm_startup_memory.ctrr_range import CTRRRangeArch,ProjectedLoaderView,B,ENTRY,PRODUCER,FIELDS,INPUTS
from research.sptm_startup_memory.ctrr_range_words import WORDS
from research.sptm_startup_memory.ctrr_range_oracle import original
from research.sptm_startup_memory.device_tree import project_template
from research.sptm_startup_memory.mapped_view_check import state_json
U=C.c_uint64
Read=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_uint,C.POINTER(U))
Write=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U)
Reg=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U)
class Services(C.Structure):_fields_=[('context',C.c_void_p),('read',Read),('write',Write),('reg_write',Reg)]
class Result(C.Structure):
    _fields_=[(n,U)for n in('stop','origin','property','detail','producer_entered','fields_written')]+[('arguments',U*12)]

def readable(out,physical,loader_address,loader_data):
    so=out/'ctrr_range.so';subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(so),
        str(Path(__file__).with_name('ctrr_range.c'))],check=True,env=dict(os.environ,TMPDIR=str(out)))
    lib=C.CDLL(str(so));lib.sptm_ctrr_gather.argtypes=[C.POINTER(Services),U,C.POINTER(Result)]
    reads=0;writes=[];errors=[]
    @Read
    def read(ctx,address,n,target):
        nonlocal reads
        if B<=address<=B+0x140000-n:q=physical[address-B:address-B+n]
        elif loader_address<=address<=loader_address+len(loader_data)-n:q=loader_data[address-loader_address:address-loader_address+n]
        else:errors.append(hex(address));return -1
        target[0]=int.from_bytes(q,'little');reads+=1;return 0
    @Write
    def write(ctx,address,value):writes.append([hex(address),hex(value)]);return -1
    @Reg
    def reg(ctx,pc,value):errors.append('unexpected hardware operation');return -1
    services=Services(None,read,write,reg);r=Result()
    rc=lib.sptm_ctrr_gather(C.byref(services),B,C.byref(r))
    assert rc==1 and not errors and not writes and r.producer_entered==0 and r.fields_written==0
    assert(r.stop,r.origin,r.property,r.detail)==(B+0x947d4,B+0x728ec,B+0x69c0,0xffffffff)
    return dict(result='PASS',read_callbacks=reads,missing_property='CL4-rx',producer_entered=False,
        fields_written=0,diagnostic_origin=hex(r.origin),stop=hex(r.stop),detail=hex(r.detail))

def run(a):
    out=a.output;out.mkdir(parents=True,exist_ok=True)
    p,old,saved=restore_saved(a,expected_pc=B+0x947d4)
    consumer=copy.deepcopy(saved['frame']);physical=bytes(p.backing.data);stack_before=bytes(p.backing.storages[0]['data'])
    template=ROOT/'runs/sptm-startup-dt/source/DeviceTree.j717ap.template.dtb'
    dt,changes,nodes=project_template(template.read_bytes())
    wrapper=p.backing.integer(B+0x589a0);dt_address=p.backing.integer(wrapper);dt_size=p.backing.integer(wrapper+8)
    assert dt_size==len(dt)==299284 and dt_address==B+0x410000
    backing=ProjectedLoaderView(p.backing,dt_address,dt,str(template));p.backing=backing
    p.domain.backing=backing;p.memory.backing=backing;p.memory.memory.backing=backing
    arch=CTRRRangeArch(old.provider,p.bank_arch,p.memory,p.state,key_b=old.key_b,key_a=old.key_a,
        cpu_context=old.cpu_context,finite=p.finite,pipeline_arch=old.pipeline_arch,scope_inventory=old.scope_inventory,
        cold_inventory=old.cold_inventory,control_context=old.control_context,genter_context=old.genter_context,
        permission_context=old.permission_context,counter_context=old.counter_context)
    for n in('local_epoch','window','last_dsb','completed_requests','layout_dmb','unmap_window','control_bank',
        'control_operation','control_window','control_request_ids','genter_state','genter_done','permission_state','counter_state','local_signers'):
        setattr(arch,n,getattr(old,n))
    p.route.a=arch;arch.token=p.token
    # Explicit late-producer component entry on unused independent LAB stack.
    # Its nested BLs produce LR/FP/PAC; no enclosing73638 return is fabricated.
    sp=B+0x3d8000;assert stack_before[0x7000:0x8100]==bytes([0xa5])*0x1100
    p.state.update(pc=ENTRY,sp=sp);p.bank_arch.stack_context['sp_banks']['SP_EL0']=sp
    arch.genter_state['worlds']['SPTM']['sp_el0']=sp
    initial=copy.deepcopy(p.state);fields_before=[backing.integer(x)for x in FIELDS]
    assert fields_before==[0]*12
    sys.path.insert(0,str(ROOT/'research/txm_sptm_panic'));from panic_target import images,image_read
    firmware=images(a.artifact_root)
    for off,(word,text)in WORDS.items():assert image_read(firmware,B+off,4)==word.to_bytes(4,'little')
    first=len(p.domain.events)
    try:resume_component(p.route,p.token)
    except Exception as exc:
        assert getattr(exc,'pc',None)in(B+0x947d4,0x947d4)and exc.why=='NEED_LOCAL_DIAGNOSTIC_SERVICE_947D4'
        stop=dict(pc=hex(B+0x947d4),reason=exc.why)
    else:raise AssertionError('required CL4-rx must preserve the loader gap')
    raw=original(physical,stack_before,initial,backing.abi,arch.key_b,dt_address,dt,arch.code_words,B+0x947d4)
    assert raw['frame']=={k:p.state[k]for k in raw['frame']}
    assert bytes(backing.data)==physical==raw['physical']and bytes(backing.storages[0]['data'])==raw['stack']
    assert raw['query_names']==['CL4-rx']and PRODUCER not in raw['visited']
    assert [backing.integer(x)for x in FIELDS]==fields_before
    assert p.state['x'][0]==B+0x6b34
    # At728f4 the actual query status/property pointer become varargs.
    args=[e for e in raw['writes']if e[1]==B+0x728f4]
    assert len(args)==2 and int.from_bytes(bytes.fromhex(args[0][3]),'little')==0xffffffff
    assert int.from_bytes(bytes.fromhex(args[1][3]),'little')==B+0x69c0
    c=readable(out,physical,dt_address,dt)
    physical_path=(a.checkpoint.parent/saved['ram']['path']).resolve()
    checkpoint=copy.deepcopy(saved);checkpoint.update(frame=state_json(p.state),stack_banks=p.bank_arch.stack_context,
        execution_context=p.context,genter_state=arch.genter_state,ctrr_consumer_frame=consumer)
    checkpoint['ram']['path']=str(physical_path)
    checkpoint['ram']['provenance']='unchanged immutable prior physical checkpoint; no physical copy generated'
    checkpoint['separate_storage'][0]['path']='continued.stack.bin'
    checkpoint['ctrr_range']=dict(source_checkpoint=str(a.checkpoint),component_entry=hex(ENTRY),component_sp=hex(sp),
        actual_producer=hex(PRODUCER),actual_first_writer=hex(B+0x765a4),producer_executed=False,missing='CL4-rx',stop=stop,
        loader_storage=dict(template=str(template),base=hex(dt_address),size=dt_size,projection='clear property-length bit31 only',
            readonly=True,changes=len(changes)),consumer_resume='blocked before first producer input; original75300 consumer Frame retained',
        ttbr_transition_executed=False)
    (out/'continued.stack.bin').write_bytes(backing.storages[0]['data'])
    (out/'continued.json').write_text(json.dumps(checkpoint,indent=2)+'\n')
    checks=dict(result='PASS',new_target_instructions=len(raw['visited']),new_bound_words=len(WORDS),
        actual_caller_input_path='74db0 ->74dc0 BL72858 ->726a0',actual_first_writer='765a4 STR X0,[B+58000,+818]',
        producer_arguments=[dict(range=n,begin=lo,inclusive_end=hi+' base+length-1')for n,lo,hi in INPUTS],
        source='published /chosen/memory-map runtime properties',missing_property='CL4-rx',producer_executed=False,
        field_writes=0,consumer_advanced=False,full_frame_pa_stack_original_equal=True,c_readable=c,
        independent_loader_projection=dict(bytes=len(dt),changed_lengths=len(changes),runtime_properties_added=0),
        stop=stop,physical_bytes_copied_to_output=0,stack_checkpoint_bytes=len(raw['stack']),old_passed_checks_rerun=False,
        real_boot_boundary='890b0 loader attrs; original TTBR publication unexecuted')
    (out/'checks.json').write_text(json.dumps(checks,indent=2)+'\n')
    print(json.dumps(dict(output=str(out),**checks)))

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--artifact-root',type=Path,required=True)
    parser.add_argument('--checkpoint',type=Path,default=ROOT/'runs/sptm-counter-setup/20261210T135024.974920Z/continued.json')
    parser.add_argument('--output',type=Path,default=Path('/mnt/c/Users/Color_Fox/apple-research-generated/20261210/sptm-ctrr-range'))
    a=parser.parse_args();a.output.mkdir(parents=True,exist_ok=True)
    (a.output/'experiment.json').write_text(json.dumps(dict(hypothesis='real range globals come from76524 arguments collected by74db0 from required runtime memory-map properties',
        expected='first actual CL4-rx lookup rejects absent template input; real diagnostic and independent C agree; no final range pointer/value seeded',
        input='accepted PA checkpoint plus separately declared readonly projected original DT and unused LAB component stack',
        reject='fill58818 directly; invent CL4 loader ranges; duplicate physical dumps or replay prior checks'),indent=2)+'\n')
    try:run(a)
    except BaseException:(a.output/'failure.txt').write_text(traceback.format_exc());raise
