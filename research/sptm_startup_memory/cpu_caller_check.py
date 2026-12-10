"""New caller only: strict MSR boundary, real base ADR, TPIDR publication/BL."""
import argparse
import copy
import ctypes as C
from datetime import datetime,timezone
import json
from pathlib import Path
import subprocess
import sys
import traceback

ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from research.sptm import adapter
from research.sptm.caller_checks import prepare_owner_return
from research.sptm.owner_pac_checks import lab_config
from research.sptm_startup_memory.boot_layout import resume
from research.sptm_startup_memory.cpu_caller import CPUCallerArch,B,ENTRY,WRITE,BASE_PRODUCER,BOUNDARY,CPU_BASE,SPANS,CALLER_WORDS
import unicorn
from unicorn import arm64_const as A

U=C.c_uint64
ArchWrite=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_uint32,C.c_char_p,U)
class Frame(C.Structure):
    _fields_=[('x',U*31),('q',(C.c_ubyte*16)*32),('sp',U),('pc',U),('nzcv',U)]
class Services(C.Structure):_fields_=[('context',C.c_void_p),('arch_write',ArchWrite)]
class Result(C.Structure):_fields_=[('stop_pc',U),('reason',C.c_uint32)]


def restore(a):
    saved=json.loads(a.checkpoint.read_text());p=prepare_owner_return(adapter.load_artifacts(a.artifact_root))
    p.backing.data[:]=(a.checkpoint.parent/saved['ram']['path']).read_bytes()
    frame=copy.deepcopy(saved['frame']);frame['q']=[bytes.fromhex(q)for q in frame['q']]
    p.state.clear();p.state.update(frame)
    p.context.clear();p.context.update(copy.deepcopy(saved['execution_context']))
    p.bank_arch.stack_context=copy.deepcopy(saved['stack_banks'])
    p.token.clear();p.token.update(copy.deepcopy(saved['fetch_token']))
    p.finite.context.clear();p.finite.context.update(copy.deepcopy(saved['finite_context']))
    p.finite.entries[:]=copy.deepcopy(saved['finite_entries'])
    p.finite.accesses[:]=copy.deepcopy(saved['finite_accesses'])
    p.finite.requests[:]=copy.deepcopy(saved['finite_requests'])
    pipeline=p.route.a;pipeline.pipeline.clear();pipeline.pipeline.update(copy.deepcopy(saved['pipeline']))
    key=lab_config();ka=dict(key,key_name='APIA',enia=key['enib']);del ka['enib']
    ka['key_lo']^=0x1111111111111111;ka['key_hi']^=0x2222222222222222
    arch=CPUCallerArch(pipeline,p.bank_arch,p.memory,p.state,key_b=key,key_a=ka,
        cpu_context=dict(complete=True,world_bank=p.context['bank'],mode=1,tpidr_el2=None),
        finite=p.finite,pipeline_arch=pipeline,scope_inventory=dict(complete=True,
            ordinary_accesses='same-CompletionMemory-synchronous-return',
            tlbi_requests='same-finite-provider-complete',other_async_operations=[]))
    for name in('local_epoch','window','last_dsb','completed_requests','layout_dmb'):
        setattr(arch,name,copy.deepcopy(saved['maintenance'][name]))
    p.route.a=arch;arch.token=p.token
    assert p.state['pc']==ENTRY and p.context['cpu_data_pointer']==CPU_BASE
    return p,arch,saved


def raw(data,initial,boundary,write_allowed):
    u=unicorn.Uc(unicorn.UC_ARCH_ARM64,unicorn.UC_MODE_ARM)
    u.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX);u.mem_map(B,(len(data)+4095)&~4095);u.mem_write(B,data)
    def reg(name):return getattr(A,'UC_ARM64_REG_'+name.upper())
    for i,v in enumerate(initial['x']):u.reg_write(reg('x'+str(i)),v)
    for i,v in enumerate(initial['q']):u.reg_write(reg('q'+str(i)),int.from_bytes(v,'little'))
    u.reg_write(reg('sp'),initial['sp']);u.reg_write(reg('nzcv'),initial['nzcv']<<28)
    visited=[];effects=[];writes=[]
    def instruction(u,pc,size,context):
        if pc==boundary:u.emu_stop();return
        word,text=CALLER_WORDS[pc-B];assert bytes(u.mem_read(pc,4))==word.to_bytes(4,'little')
        visited.append(pc)
        if pc==WRITE:
            assert write_allowed and text=='msr tpidr_el2, x24'
            value=u.reg_read(reg('x24'));assert value==CPU_BASE
            writes.append(dict(pc=hex(pc),word=hex(word),register='tpidr_el2',value=hex(value)))
            u.reg_write(reg('pc'),pc+4)
    def memory(u,kind,address,width,value,context):
        effects.append([kind,u.reg_read(reg('pc')),address,width])
    u.hook_add(unicorn.UC_HOOK_CODE,instruction)
    u.hook_add(unicorn.UC_HOOK_MEM_READ|unicorn.UC_HOOK_MEM_WRITE,memory)
    u.emu_start(initial['pc'],0,count=100)
    frame=dict(x=[u.reg_read(reg('x'+str(i)))for i in range(31)],
        q=[u.reg_read(reg('q'+str(i))).to_bytes(16,'little')for i in range(32)],
        sp=u.reg_read(reg('sp')),pc=u.reg_read(reg('pc')),nzcv=u.reg_read(reg('nzcv'))>>28)
    assert frame['pc']==boundary and not effects
    return bytes(u.mem_read(B,len(data))),frame,visited,writes


def phase(p,arch,name,out,boundary=None):
    initial=copy.deepcopy(p.state);before=bytes(p.backing.data);first=len(p.domain.events)
    (out/(name+'-entry.json')).write_text(json.dumps(dict(initial,q=[q.hex()for q in initial['q']]),indent=2)+'\n')
    if boundary is None:
        try:resume(p.route,p.token,limit=100)
        except Exception as exc:
            assert getattr(exc,'pc',None)in(WRITE,WRITE-B)
            assert getattr(exc,'why',None)=='NEED_EXPLICIT_CPU_CALLER_ARCH_WRITE_CONTEXT'
            boundary=WRITE;outcome=dict(pc=hex(WRITE),reason=exc.why)
        else:raise AssertionError('missing architecture write context must stop')
    else:outcome=resume(p.route,p.token,boundary=boundary,limit=100)
    original,frame,visited,writes=raw(before,initial,boundary,arch.architectural_writes is not None)
    assert {k:p.state[k]for k in frame}==frame and bytes(p.backing.data)==original==before
    assert not[e for e in p.domain.events[first:]if e['kind']in('read','write','completed-acquire')and e['pc']!=e['address']]
    final=dict(p.state,q=[q.hex()for q in p.state['q']])
    (out/(name+'-continued-frame.json')).write_text(json.dumps(final,indent=2)+'\n')
    report=dict(name=name,instructions=len(visited),outcome=outcome,
        full_frame_ram_no_data_access_equal=True,architecture_writes=writes)
    (out/(name+'-phase.json')).write_text(json.dumps(report,indent=2)+'\n')
    return report,initial,frame


def c_frame(state):
    f=Frame()
    for i,v in enumerate(state['x']):f.x[i]=v
    for i,q in enumerate(state['q']):
        for j,v in enumerate(q):f.q[i][j]=v
    for key in('sp','pc','nzcv'):setattr(f,key,state[key])
    return f


def c_output(frame):
    return dict(x=list(frame.x),q=[bytes(q)for q in frame.q],sp=frame.sp,pc=frame.pc,nzcv=frame.nzcv)


def readable(out,initial,missing_frame,base_frame,final_frame):
    so=out/'cpu_caller.so';subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
        '-o',str(so),str(Path(__file__).with_name('cpu_caller.c'))],check=True)
    lib=C.CDLL(str(so));lib.sptm_cpu_caller.argtypes=[C.POINTER(Services),U,C.POINTER(Frame),C.POINTER(Result)]
    lib.sptm_cpu_caller_base.argtypes=[U,C.POINTER(Frame)]
    empty=Services(None,ArchWrite());frame=c_frame(initial);result=Result()
    rc=lib.sptm_cpu_caller(C.byref(empty),B,C.byref(frame),C.byref(result))
    assert rc==1 and result.reason==1 and result.stop_pc==WRITE and c_output(frame)==missing_frame
    frame.pc=BASE_PRODUCER;lib.sptm_cpu_caller_base(B,C.byref(frame));assert c_output(frame)==base_frame
    writes=[];errors=[]
    @ArchWrite
    def write(ctx,pc,word,name,value):
        if(pc,word,name,value)!=(WRITE,CALLER_WORDS[0x896c4][0],b'tpidr_el2',CPU_BASE):
            errors.append('architecture write binding');return -1
        writes.append(dict(pc=hex(pc),word=hex(word),register='tpidr_el2',value=hex(value)));return 0
    services=Services(None,write);frame.pc=WRITE
    rc=lib.sptm_cpu_caller(C.byref(services),B,C.byref(frame),C.byref(result))
    assert rc==0 and not result.reason and result.stop_pc==BOUNDARY and c_output(frame)==final_frame and not errors
    return dict(missing_context_stop=hex(WRITE),full_integer_simd_frame_equal=True,architecture_writes=writes)


def run(a,out):
    p,arch,saved=restore(a)
    sys.path.insert(0,str(ROOT/'research/txm_sptm_panic'))
    from panic_target import images,image_read
    source=images(a.artifact_root)
    for off,(word,text)in CALLER_WORDS.items():assert image_read(source,B+off,4)==word.to_bytes(4,'little')
    before=bytes(p.backing.data);initial=copy.deepcopy(p.state);inherited_x24=p.state['x'][24]
    reports=[]
    report,_,missing_frame=phase(p,arch,'missing-MSR-context',out);reports.append(report)
    assert arch.register_values=={}and arch.architectural_write_index==0
    # The earlier staged CPU call started896b8 and did not execute89648 ADR.
    # Produce its caller base with the actual original ADR/NOP, retaining the
    # same Frame/RAM and the already executed896c0 index reset.
    p.state['pc']=BASE_PRODUCER
    report,_,base_frame=phase(p,arch,'real-cpu-base-producer',out,boundary=B+0x89650);reports.append(report)
    assert p.state['x'][24]==CPU_BASE
    arch.architectural_writes=dict(complete=True,world_bank=p.context['bank'],current_el=p.context['current_el'],
        guarded=p.context['guarded'],semantics='register-storage-projection',
        provenance=dict(kind='LAB',description='explicit writable TPIDR_EL2 slot in the saved world; hardware trapping/delivery not inferred'),
        operations=[dict(pc=WRITE,word=CALLER_WORDS[0x896c4][0],register='tpidr_el2',operation='write')])
    p.state['pc']=WRITE
    report,_,final_frame=phase(p,arch,'publish-and-first-allocation-call',out,boundary=BOUNDARY);reports.append(report)
    c=readable(out,initial,missing_frame,base_frame,final_frame)
    assert c['architecture_writes']==report['architecture_writes']
    assert p.state['x'][:3]==[1,1,2]and p.state['x'][30]==B+0x89714
    assert arch.register_values=={'tpidr_el2':CPU_BASE}and arch.architectural_write_index==1
    assert bytes(p.backing.data)==before
    (out/'continued.ram.bin').write_bytes(p.backing.data)
    checkpoint=copy.deepcopy(saved);checkpoint.update(frame=dict(p.state,q=[q.hex()for q in p.state['q']]),
        ram=dict(base=hex(B),path='continued.ram.bin'),execution_context=p.context,stack_banks=p.bank_arch.stack_context,
        cpu_register_context=arch.cpu_context,
        architecture_registers=dict(complete=True,world_bank=p.context['bank'],semantics='register-storage-projection',
            provenance=arch.architectural_writes['provenance'],values=arch.register_values,
            writers={'tpidr_el2':dict(pc=hex(WRITE),source_register='x24',base_producer_pc=hex(BASE_PRODUCER))}),
        cpu_caller=dict(source_checkpoint=str(a.checkpoint),entry=hex(ENTRY),inherited_x24=hex(inherited_x24),
            actual_base_producer=hex(BASE_PRODUCER),base_producer_staged=True,first_callee=hex(BOUNDARY),
            arguments=[1,1,2],return_pc=hex(B+0x89714),callee_executed=False),
        source='same CPU-initializer return RAM; original caller base ADR and TPIDR publication to first87334 entry')
    (out/'continued.json').write_text(json.dumps(checkpoint,indent=2)+'\n')
    checks=dict(result='PASS',new_cases=1,source_checkpoint=str(a.checkpoint),old_cpu_function_or_checks_rerun=False,
        bound_source_words=len(CALLER_WORDS),executed_words=sum(r['instructions']for r in reports),phases=reports,c=c,
        inherited_x24=hex(inherited_x24),produced_x24=hex(CPU_BASE),tpidr_el2=hex(arch.register_values['tpidr_el2']),
        tpidr_value_host_input=False,base_producer_staged=True,complete_ram_unchanged=True,
        next=dict(pc=hex(BOUNDARY),function='87334',arguments=[1,1,2],return_pc=hex(B+0x89714),callee_executed=False),
        remaining='GXF C11_1 current-CPU binding remains explicit; TPIDR_EL2 now has its actual MSR producer in the LAB storage model')
    (out/'checks.json').write_text(json.dumps(checks,indent=2)+'\n')
    print(json.dumps(dict(result='PASS',new_cases=1,output=str(out),executed_words=checks['executed_words'],
        tpidr_el2=hex(CPU_BASE),next=checks['next'])))


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--artifact-root',type=Path,required=True)
    parser.add_argument('--checkpoint',type=Path,default=ROOT/'runs/sptm-cpu-constructor-tail/20261210T094631.854646Z/continued.json')
    a=parser.parse_args();out=ROOT/'runs/sptm-cpu-caller'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ');out.mkdir(parents=True)
    (out/'experiment.json').write_text(json.dumps(dict(
        hypothesis='actual89648 caller base ADR supplies896c4 TPIDR_EL2 write after the saved CPU return; next service is87334',
        expected='missing write context stops896c4; original base ADR plus explicit LAB writable slot publishes CPU array and reachesBL87334; raw/C fullFrame and RAM agree',
        reject='host-filled x24/TPIDR, inferred hardware success, replayed CPU initializer or execution beyond first callee boundary'),indent=2)+'\n')
    try:run(a,out)
    except BaseException:(out/'failure.txt').write_text(traceback.format_exc());raise
