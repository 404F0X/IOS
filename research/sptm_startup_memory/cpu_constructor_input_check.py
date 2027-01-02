"""Only the new same-domain CPU producer and constructor-prefix consumer."""
import argparse
import copy
import ctypes as C
from datetime import datetime,timezone
import json
from pathlib import Path
import struct
import subprocess
import sys
import traceback

ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from research.sptm import event5
from research.sptm.owner_pac import authenticate48
from research.sptm_startup_memory.constructor_tail_check import restore as restore_saved
from research.sptm_startup_memory.sort_check import state_json
from research.sptm_startup_memory.boot_layout import resume
from research.sptm_startup_memory.cpu_constructor_input import CPUConstructorInputArch,B,ENTRY,CPU_REGISTER_READ,CONSTRUCTOR,CPU_ARRAY
from research.sptm_cpu_entry.words import WORDS as CPU_WORDS
from research.txm_sptm_panic.projection import RegisterProjection
import unicorn
from unicorn import arm64_const as A

U=C.c_uint64
Read=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,U)
Write=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,U)
class Property(C.Structure):_fields_=[('status',C.c_int32),('size',C.c_uint32),('address',U)]
Query=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,C.POINTER(Property))
class Services(C.Structure):
    _fields_=[('context',C.c_void_p),('read',Read),('write',Write),('query',Query)]
class Result(C.Structure):
    _fields_=[(name,U)for name in('stop_pc','diagnostic_pc','property','cpu','per_cpu_va','detail')]


def prepare(a):
    p,old,key,saved=restore_saved(a)
    projection=RegisterProjection({B+pc:word.to_bytes(4,'little')for pc,(word,text)in CPU_WORDS.items()},
        {},dict(p.bank_arch.stack_context['sp_banks']),spsel=p.bank_arch.stack_context['pstate_sp'])
    # Explicit selected-CPU architectural binding. The call's CPU index is
    # produced by actual896b8, while its object and e38 are target-computed.
    p.context['cpu_data_pointer']=CPU_ARRAY;p.context['cpu_data_bank']=p.context['bank']
    arch=CPUConstructorInputArch(old.provider,p.bank_arch,p.memory,p.state,key_b=old.key_b,key_a=old.key_a,
        cpu_context=dict(complete=True,world_bank=p.context['bank'],mode=1,tpidr_el2=CPU_ARRAY),
        finite=p.finite,pipeline_arch=old.pipeline_arch,scope_inventory=old.scope_inventory,
        register_projection=projection)
    for name in('local_epoch','window','last_dsb','completed_requests','layout_dmb'):
        setattr(arch,name,copy.deepcopy(getattr(old,name)))
    arch.token=p.token;p.route.a=arch;p.state['pc']=ENTRY
    return p,arch,key,saved


def raw(data,initial,key,words,boundary,registers):
    u=unicorn.Uc(unicorn.UC_ARCH_ARM64,unicorn.UC_MODE_ARM)
    u.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX);u.mem_map(B,(len(data)+4095)&~4095);u.mem_write(B,data)
    def reg(name):return getattr(A,'UC_ARM64_REG_'+name.upper())
    for i,v in enumerate(initial['x']):u.reg_write(reg('x'+str(i)),v)
    for i,v in enumerate(initial['q']):u.reg_write(reg('q'+str(i)),int.from_bytes(v,'little'))
    u.reg_write(reg('sp'),initial['sp']);u.reg_write(reg('nzcv'),initial['nzcv']<<28)
    effects=[];visited=[];observations=[]
    def instruction(u,pc,size,context):
        if pc==boundary:u.emu_stop();return
        word,text=words[pc-B];assert bytes(u.mem_read(pc,4))==word.to_bytes(4,'little')
        visited.append(pc)
        if text.startswith('mrs '):
            target,name=text[4:].split(', ')
            assert (pc,word,name)in registers
            value=registers[pc,word,name];u.reg_write(reg(target),value);u.reg_write(reg('pc'),pc+4)
            observations.append(dict(pc=hex(pc),register=name,value=hex(value)))
        elif text=='pacibsp':
            value=event5.qarma.sign_canonical48(u.reg_read(reg('x30')),u.reg_read(reg('sp')),
                key['key_lo'],key['key_hi'],algorithm=key['algorithm'],version=key['version'])
            u.reg_write(reg('x30'),value);u.reg_write(reg('pc'),pc+4)
        elif text in('autibsp','retab'):
            value,ok=authenticate48(u.reg_read(reg('x30')),u.reg_read(reg('sp')),
                key['key_lo'],key['key_hi'],algorithm=key['algorithm'],version=key['version'])
            assert ok
            if text=='autibsp':u.reg_write(reg('x30'),value)
            u.reg_write(reg('pc'),value if text=='retab'else pc+4)
    def memory(u,kind,address,width,value,context):
        pc=u.reg_read(reg('pc'));part=bytes(u.mem_read(address,width))if kind==unicorn.UC_MEM_READ else(value&((1<<(width*8))-1)).to_bytes(width,'little')
        effects.append(['r'if kind==unicorn.UC_MEM_READ else'w',pc,address,part.hex()])
    u.hook_add(unicorn.UC_HOOK_CODE,instruction)
    u.hook_add(unicorn.UC_HOOK_MEM_READ|unicorn.UC_HOOK_MEM_WRITE,memory)
    u.emu_start(initial['pc'],0,count=20000)
    frame=dict(x=[u.reg_read(reg('x'+str(i)))for i in range(31)],
        q=[u.reg_read(reg('q'+str(i))).to_bytes(16,'little')for i in range(32)],
        sp=u.reg_read(reg('sp')),pc=u.reg_read(reg('pc')),nzcv=u.reg_read(reg('nzcv'))>>28)
    assert frame['pc']==boundary
    return bytes(u.mem_read(B,len(data))),frame,effects,visited,observations


def phase(p,arch,key,name,out):
    initial=copy.deepcopy(p.state);before=bytes(p.backing.data);first=len(p.domain.events)
    (out/(name+'-entry.json')).write_text(json.dumps(state_json(initial),indent=2)+'\n')
    (out/(name+'-entry.ram.bin')).write_bytes(before)
    try:resume(p.route,p.token,limit=20000)
    except Exception as exc:
        assert hasattr(exc,'pc')and hasattr(exc,'why')
        pc=exc.pc if exc.pc>=B else B+exc.pc
        outcome=dict(pc=hex(pc),reason=exc.why)
    else:raise AssertionError('expected actual architecture/resource boundary')
    registers={(B+off,arch.code_words[off][0],name):value for off,name,value in(
        (0x75e18,'s3_6_c15_c8_0',1),(0x75e20,'s3_6_c15_c11_1',CPU_ARRAY))}
    original,frame,effects,visited,observations=raw(before,initial,key,arch.code_words,pc,registers)
    assert {k:p.state[k]for k in frame}==frame,name+' full Frame'
    assert bytes(p.backing.data)==original,name+' complete RAM'
    native=[['w'if e['kind']=='write'else'r',e['pc'],e['address'],e['value']]
        for e in p.domain.events[first:]if e['kind']in('read','write','completed-acquire')and e['pc']!=e['address']]
    def beats(rows):return[(k,pc,a+i,v)for k,pc,a,data in rows for i,v in enumerate(bytes.fromhex(data))]
    assert beats(native)==beats(effects),name+' ordered access bytes'
    (out/(name+'-raw-effects.json')).write_text(json.dumps(effects)+'\n')
    (out/(name+'-continued.ram.bin')).write_bytes(p.backing.data)
    report=dict(name=name,instructions=len(visited),outcome=outcome,
        raw_full_frame_ram_ordered_bytes_equal=True,architectural_reads=observations)
    (out/(name+'-phase.json')).write_text(json.dumps(report,indent=2)+'\n')
    (out/(name+'-continued-frame.json')).write_text(json.dumps(dict(p.state,q=[q.hex()for q in p.state['q']]),indent=2)+'\n')
    return report,before,initial,effects


def compare_c(out,initial,mode,cpu):
    lib=C.CDLL(str(out/'cpu_constructor_input.so'))
    ram=bytearray(initial);accesses=[];queries=[];errors=[]
    def get(a,n):
        if not B<=a<=B+len(ram)-n:errors.append([hex(a),n]);return None
        return bytes(ram[a-B:a-B+n])
    def integer(a,n=8):return int.from_bytes(get(a,n),'little')
    @Read
    def read(ctx,a,dst,n):
        value=get(a,n)
        if value is None:return -1
        C.memmove(dst,value,n);accesses.append(['r',a,value.hex()]);return 0
    @Write
    def write(ctx,a,src,n):
        if get(a,n)is None:return -1
        value=C.string_at(src,n);ram[a-B:a-B+n]=value;accesses.append(['w',a,value.hex()]);return 0
    @Query
    def query(ctx,pc,name,result):
        assert(pc,name)==(B+0x75efc,B+0x66fe)
        key=get(name,64).split(bytes(1))[0].decode();assert key=='TXM-ro'
        # Query the same target-published actual memory-map node directly.
        node=integer(B+0x586f8);count=integer(node,4);cursor=node+8;result[0].status=-1
        for _ in range(count):
            prop=get(cursor,32).split(bytes(1))[0].decode();size=integer(cursor+32,4)
            if prop==key:result[0].status=1;result[0].address=cursor+36;result[0].size=size;break
            cursor=(cursor+36+size+3)&~3
        queries.append(dict(pc=hex(pc),property=key,status=result[0].status));return 0
    services=Services(None,read,write,query);result=Result()
    fn=lib.sptm_cpu_constructor_input if mode=='cpu-producer'else lib.sptm_cpu_constructor_consume
    fn.argtypes=[C.POINTER(Services),U,U,C.POINTER(Result)]
    rc=fn(C.byref(services),B,0 if mode=='cpu-producer'else cpu,C.byref(result))
    assert rc==1 and not errors
    (out/(mode+'-c-accesses.json')).write_text(json.dumps(accesses)+'\n')
    return bytes(ram),dict(rc=rc,**{name:hex(getattr(result,name))for name,_ in Result._fields_}),queries


def run(a,out):
    p,arch,key,saved=prepare(a)
    sys.path.insert(0,str(ROOT/'research/txm_sptm_panic'))
    from panic_target import images,image_read
    source=images(a.artifact_root)
    for off in list(range(0x89d5c,0x89ed8,4))+list(range(0x75e14,0x7615c,4))+[0x896b8,0x896bc]:
        assert image_read(source,B+off,4)==arch.code_words[off][0].to_bytes(4,'little')
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(out/'cpu_constructor_input.so'),
        str(Path(__file__).with_name('cpu_constructor_input.c'))],check=True)
    report,before,initial,effects=phase(p,arch,key,'cpu-producer',out)
    assert report['outcome']==dict(pc=hex(CPU_REGISTER_READ),reason='NEED_EXPLICIT_CPU_ENTRY_REGISTER_mpidr_el1')
    cpu=CPU_ARRAY;per_cpu=p.backing.integer(cpu+0xe38)
    assert per_cpu and p.state['x'][8]==cpu
    producer_snapshot=dict(frame=dict(p.state,q=[q.hex()for q in p.state['q']]),ram=dict(base=hex(B),path='cpu-producer-continued.ram.bin'),
        cpu=hex(cpu),per_cpu_va=hex(per_cpu),source_checkpoint=str(a.checkpoint),stop=report['outcome'])
    (out/'cpu-producer-checkpoint.json').write_text(json.dumps(producer_snapshot,indent=2)+'\n')
    # Explicit staged call consumes the already produced e38 before the
    # suspended CPU routine's MPIDR-dependent remainder. Its live stack
    # remains intact under the constructor's own real PAC prologue.
    p.state['pc']=CONSTRUCTOR;p.state['x'][30]=B+0x75d54
    phase(p,arch,key,'constructor-consumer',out)
    compare_recorded(a,out)


def compare_recorded(a,out):
    """Finish independent C/data checks from saved successful raw phases only."""
    saved=json.loads(a.checkpoint.read_text());reports=[];c_reports=[];cpu=CPU_ARRAY
    for name in('cpu-producer','constructor-consumer'):
        report=json.loads((out/(name+'-phase.json')).read_text())
        expected=dict(pc=hex(CPU_REGISTER_READ),reason='NEED_EXPLICIT_CPU_ENTRY_REGISTER_mpidr_el1')if name=='cpu-producer'else dict(pc=hex(B+0x947d4),reason='NEED_LOCAL_DIAGNOSTIC_SERVICE_947D4')
        assert report['outcome']==expected
        before=(out/(name+'-entry.ram.bin')).read_bytes()
        initial=json.loads((out/(name+'-entry.json')).read_text())
        effects=json.loads((out/(name+'-raw-effects.json')).read_text())
        model,c_report,queries=compare_c(out,before,name,cpu)
        stores=[(address,len(bytes.fromhex(value)))for kind,pc,address,value in effects
            if kind=='w'and initial['sp']-0x10000<=address<initial['sp']]
        lo=min(address for address,n in stores)-B;hi=max(address+n for address,n in stores)-B
        target=(out/(name+'-continued.ram.bin')).read_bytes()
        assert target[:lo]==model[:lo]and target[hi:]==model[hi:],name+' C complete persistent RAM'
        c_report.update(complete_persistent_ram_equal=True,stack_store_interval=[hex(B+lo),hex(B+hi)],queries=queries)
        reports.append(report);c_reports.append(c_report)
    data=(out/'constructor-consumer-continued.ram.bin').read_bytes()
    integer=lambda a:int.from_bytes(data[a-B:a-B+8],'little')
    per_cpu=integer(cpu+0xe38);assert integer(B+0xa5018)==per_cpu
    (out/'continued.ram.bin').write_bytes(data)
    final_frame=json.loads((out/'constructor-consumer-continued-frame.json').read_text())
    selected_context=copy.deepcopy(saved['execution_context']);selected_context['cpu_data_pointer']=cpu
    stack=copy.deepcopy(saved['stack_banks']);stack['sp_banks'][final_frame['active_sp_bank']]=final_frame['sp']
    checkpoint=copy.deepcopy(saved);checkpoint.update(frame=final_frame,
        ram=dict(base=hex(B),path='continued.ram.bin'),execution_context=selected_context,stack_banks=stack,
        remaining_constructor_inputs=['TXM-ro','BootKC-ro','BootKC-le','CNTVCTSS_EL0'],
        cpu_constructor_input=dict(cpu=hex(cpu),per_cpu_va=hex(per_cpu),selected_cpu_context=selected_context,
            producer_stop=hex(CPU_REGISTER_READ),consumer_stage=hex(CONSTRUCTOR),source_checkpoint=str(a.checkpoint),
            cpu_producer_returned=False,full_constructor_returned=False),
        source='same88770 RAM: realCPU+e38 production, staged75e14 consumption, no MPIDR/loader value input')
    (out/'continued.json').write_text(json.dumps(checkpoint,indent=2)+'\n')
    checks=dict(result='PASS',new_cases=1,source_checkpoint=str(a.checkpoint),old_cases_rerun=False,
        reused_cpu_function_words=95,reused_complete_constructor_words=210,new_caller_words=2,
        phases=reports,c=c_reports,cpu=hex(cpu),cpu_e38=hex(per_cpu),args_00=hex(integer(B+0xa5018)),
        per_cpu_arena_pa=hex(integer(B+0x59268)),explicit_ram_inputs=[],
        architecture_binding=dict(kind='LAB-selected-CPU0-world-binding',cpu=hex(cpu),mode=1),
        missing_inputs=['MPIDR_EL1 at89e4c','actual TXM-ro at75efc/72858'],
        next='No executed SPTM writer supplies missing runtime memory-map properties; runtime loader publication remains an external input.')
    (out/'checks.json').write_text(json.dumps(checks,indent=2)+'\n')
    print(json.dumps(dict(result='PASS',new_cases=1,output=str(out),cpu=hex(cpu),cpu_e38=hex(per_cpu),args_00=hex(integer(B+0xa5018)),stops=[r['outcome']for r in reports])))


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--artifact-root',type=Path,required=True)
    parser.add_argument('--checkpoint',type=Path,default=ROOT/'runs/sptm-shared-export/20261210T091840.862618Z/continued.json')
    parser.add_argument('--compare-recorded',type=Path)
    a=parser.parse_args()
    if a.compare_recorded:
        compare_recorded(a,a.compare_recorded);raise SystemExit(0)
    out=ROOT/'runs/sptm-cpu-constructor-input'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ');out.mkdir(parents=True)
    (out/'experiment.json').write_text(json.dumps(dict(
        hypothesis='CPU+e38 is entirely derived from88770 per-CPU arena and regions before MPIDR read;75e14 can consume it in the same domain',
        expected='actual89e18 writes e38, strict89e4c stop; staged75e14 writes Args+0 then real missingTXM-ro diagnostic; raw/C agree',
        reject='host-filled CPU field/arena/region/loader property, different RAM/Frame/order, or fabricated architectural MPIDR value'),indent=2)+'\n')
    try:run(a,out)
    except BaseException:(out/'failure.txt').write_text(traceback.format_exc());raise
