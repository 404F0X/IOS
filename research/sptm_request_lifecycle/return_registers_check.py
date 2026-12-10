"""New return tail from saved data; the completed request check is reused."""
import argparse
import copy
import ctypes as C
from datetime import datetime,timezone
import json
from pathlib import Path
import subprocess
import sys
import traceback

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from research.sptm import adapter,startup
from research.sptm.caller_checks import prepare_owner_return
from research.sptm.owner_pac_checks import lab_config
from research.sptm_startup_memory.sort_check import state_json
from research.sptm_request_lifecycle.return_registers import ReturnRegisterArch,ERET,B
from research.sptm_request_lifecycle.words import WORDS
import unicorn
from unicorn import arm64_const as A

PRIOR=ROOT/'runs/sptm-request-lifecycle/20261210T084944.933335Z'


def restore(a):
    saved=json.loads((PRIOR/'checks.json').read_text())
    frame=copy.deepcopy(saved['phases'][1]['state']);frame['q']=[bytes.fromhex(q) for q in frame['q']]
    p=prepare_owner_return(adapter.load_artifacts(a.artifact_root))
    p.backing.data[:]=(PRIOR/'callback-return-ram.bin').read_bytes()
    p.state.update(frame,current_el=1,guarded=True,pstate_bank=p.context['bank'],daif=0x3c0,
        pstate_sp=1,active_sp_bank='SP_EL1',sp_world_bank=p.context['bank'])
    p.context['banks'][p.context['bank']]['daif']=0x3c0
    # Reconstruct the inactive SP from the saved first-phase result: the actual
    # 60260 push is still live until this tail restores the original SP_EL0.
    p.bank_arch.stack_context=dict(complete=True,current_el=1,guarded=True,world_bank=p.context['bank'],
        pstate_sp=1,sp_banks={'SP_EL0':saved['phases'][0]['state']['sp'],'SP_EL1':frame['sp']})
    kb=lab_config();g=dict(complete=True,world_bank=p.context['bank'],registers=dict(
        spsr_gl1=saved['explicit_inputs']['register_snapshot']['s3_6_c15_c10_3'],
        elr_gl1=saved['explicit_inputs']['register_snapshot']['s3_6_c15_c10_6']))
    arch=ReturnRegisterArch(p.route.a,p.bank_arch,p.memory,p.state,key_b=kb,key_a=None,
        cpu_context=dict(complete=True,world_bank=p.context['bank'],mode=1,tpidr_el2=None),
        finite=p.finite,pipeline_arch=p.route.a,entry_registers=saved['explicit_inputs']['register_snapshot'],
        guarded_registers=g)
    p.route.a=arch;arch.begin(p.state['pc'],p.token)
    return p,arch


def original(before,initial,registers,*,read_fault=False):
    u=unicorn.Uc(unicorn.UC_ARCH_ARM64,unicorn.UC_MODE_ARM)
    u.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    u.mem_map(B,(len(before)+4095)&~4095);u.mem_write(B,before)
    def reg(name):return getattr(A,'UC_ARM64_REG_'+name.upper())
    for i,v in enumerate(initial['x']):u.reg_write(reg('x'+str(i)),v)
    for i,v in enumerate(initial['q']):u.reg_write(reg('q'+str(i)),int.from_bytes(v,'little'))
    u.reg_write(reg('sp'),initial['sp']);u.reg_write(reg('nzcv'),initial['nzcv']<<28)
    writes=[];reads=[];result=dict(registers)
    names={'s3_6_c15_c10_3':'spsr_gl1','sp_el0':'sp_el0','s3_6_c15_c10_6':'elr_gl1'}
    def code(u,pc,size,unused):
        if pc==ERET:u.emu_stop();return
        word,text=WORDS[pc-B]
        assert bytes(u.mem_read(pc,4))==word.to_bytes(4,'little')
        if text.startswith('msr '):
            name,source=text[4:].split(', ');value=u.reg_read(reg(source))
            result[names[name]]=value;writes.append([pc,names[name],value]);u.reg_write(reg('pc'),pc+4)
    def memory(u,kind,address,width,value,unused):
        assert kind==unicorn.UC_MEM_READ
        reads.append([u.reg_read(reg('pc')),address,bytes(u.mem_read(address,width)).hex()])
    u.hook_add(unicorn.UC_HOOK_CODE,code);u.hook_add(unicorn.UC_HOOK_MEM_READ|unicorn.UC_HOOK_MEM_WRITE,memory)
    try:u.emu_start(initial['pc'],0,count=8)
    except unicorn.UcError as exc:
        if not read_fault or exc.errno!=unicorn.UC_ERR_READ_UNMAPPED:raise
    state=dict(x=[u.reg_read(reg('x'+str(i))) for i in range(31)],
        q=[u.reg_read(reg('q'+str(i))).to_bytes(16,'little') for i in range(32)],
        sp=u.reg_read(reg('sp')),pc=u.reg_read(reg('pc')),nzcv=u.reg_read(reg('nzcv'))>>28)
    assert state['pc']==(B+0x60be4 if read_fault else ERET)
    return bytes(u.mem_read(B,len(before))),state,result,writes,reads


Read=C.CFUNCTYPE(C.c_int,C.c_void_p,C.c_uint64,C.POINTER(C.c_uint64))
Write=C.CFUNCTYPE(C.c_int,C.c_void_p,C.c_uint,C.c_uint64)
class Services(C.Structure):
    _fields_=[('context',C.c_void_p),('read',Read),('write_register',Write)]


def run(a,out):
    p,arch=restore(a);initial=copy.deepcopy(p.state);before=bytes(p.backing.data)
    initial_regs=dict(arch.guarded_registers['registers'],sp_el0=p.bank_arch.stack_context['sp_banks']['SP_EL0'])
    start=len(p.domain.events)
    stop=p.stop(lambda:startup.execute(p.route,p.token,p.state['pc']-B))
    assert stop==dict(pc=hex(ERET),reason='NEED_EXPLICIT_GXF_ERET_WORLD_AND_MMU_CONTEXT'),stop
    ram,state,registers,writes,reads=original(before,initial,initial_regs)
    assert ram==bytes(p.backing.data)
    assert state_json(p.state)==state_json(state)
    observed=dict(arch.guarded_registers['registers'],sp_el0=p.bank_arch.stack_context['sp_banks']['SP_EL0'])
    assert observed==registers
    effects=p.domain.events[start:]
    assert [[e['pc'],e['field'],e['after']] for e in effects if e['kind']=='return-register-write']==writes
    assert [[e['pc'],e['address'],e['value']] for e in effects if e['kind']=='read' and e['address']!=e['pc']]==reads
    assert p.state['daif']==initial['daif']
    libpath=out/'readable.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(libpath),str(Path(__file__).with_name('return_registers.c'))],check=True)
    lib=C.CDLL(str(libpath));lib.sptm_return_registers.argtypes=[C.POINTER(Services),C.POINTER(C.c_uint64)]
    cmem=dict(initial_regs);calls=[]
    @Read
    def rd(_,address,value):
        calls.append(['read',address]);value[0]=int.from_bytes(before[address-B:address-B+8],'little');return 0
    @Write
    def wr(_,number,value):
        field=('spsr_gl1','sp_el0','elr_gl1')[number];calls.append(['write',field,value]);cmem[field]=value;return 0
    services=Services(None,rd,wr);x=(C.c_uint64*31)(*initial['x'])
    assert lib.sptm_return_registers(C.byref(services),x)==0
    assert list(x)==state['x'] and cmem==registers
    # An absent destination bank refuses the very first architecture write.
    missing,ma=restore(a);held=copy.deepcopy(missing.state);ma.guarded_registers=None
    bad=missing.stop(lambda:startup.execute(missing.route,missing.token,missing.state['pc']-B))
    assert bad==dict(pc=hex(B+0x60be0),reason='NEED_EXPLICIT_GUARDED_RETURN_REGISTER_BANK')
    assert missing.state==held
    # A real unmapped second beat of the original LDP retains both old targets.
    fault,fa=restore(a);last=B+len(fault.backing.data)-8
    fault.backing.data[-8:]=bytes.fromhex('8877665544332211')
    fault.state['x'][9]=last-0xa0
    fi=copy.deepcopy(fault.state);fb=bytes(fault.backing.data)
    fr=dict(fa.guarded_registers['registers'],sp_el0=fault.bank_arch.stack_context['sp_banks']['SP_EL0'])
    try:
        startup.execute(fault.route,fault.token,fault.state['pc']-B)
        raise AssertionError('missing second-beat read fault')
    except Exception as exc:
        assert fault.state['pc']==B+0x60be4,(type(exc).__name__,str(exc))
        fault_reason=type(exc).__name__+': '+str(exc)
    fram,fstate,fregs,fwrites,freads=original(fb,fi,fr,read_fault=True)
    assert state_json(fault.state)==state_json(fstate)
    assert fstate['x'][10:12]==fi['x'][10:12]
    assert bytes(fault.backing.data)==fram
    assert fa.guarded_registers['registers']=={k:fregs[k] for k in ('spsr_gl1','elr_gl1')}
    cx=(C.c_uint64*31)(*fi['x']);cf=dict(fr);fcalls=[]
    @Read
    def fail_read(_,address,value):
        fcalls.append(['read',address])
        if address==last+8:return 77
        assert address==last
        value[0]=int.from_bytes(fb[-8:],'little');return 0
    @Write
    def fault_write(_,number,value):
        field=('spsr_gl1','sp_el0','elr_gl1')[number]
        fcalls.append(['write',field,value]);cf[field]=value;return 0
    fs=Services(None,fail_read,fault_write)
    assert lib.sptm_return_registers(C.byref(fs),cx)==77
    assert list(cx)==fstate['x'] and cf==fregs
    assert len(fcalls)==3 and fcalls[-1]==['read',last+8]
    report=dict(result='PASS',new_cases=3,reused_checkpoint=str(PRIOR),request_prefix_check_rerun=False,
        next_boundary=stop,state=state_json(state),registers=registers,ordered_writes=writes,ordered_reads=reads,
        full_frame_ram_and_registers_equal=True,independent_c_equal=True,missing_bank_stop=bad,
        second_beat_fault=dict(pc=hex(B+0x60be4),model=fault_reason,
            both_targets_preserved=True,raw='UC_ERR_READ_UNMAPPED',c_status=77,callbacks=fcalls),
        explicit_architecture='new finite fetch inventory; saved data Frame/RAM, saved-register inputs and reconstructed SP banks',
        reference='AsahiLinux/m1n1@1c6e5d8914628250709350418546f6bdc426f8cd: hv_sprr.c VREG_STORED(SPSR_GL1/ELR_GL1)')
    continued=copy.deepcopy(p.state);continued['q']=[q.hex() for q in continued['q']]
    (out/'continued.ram.bin').write_bytes(ram)
    (out/'continued.json').write_text(json.dumps(dict(frame=continued,execution_context=p.context,
        stack_banks=p.bank_arch.stack_context,guarded_registers=arch.guarded_registers,
        entry_registers=arch.entry_registers,fetch_token=p.token,finite_context=p.finite.context,
        finite_entries=p.finite.entries,finite_accesses=p.finite.accesses,finite_requests=p.finite.requests,
        pipeline=arch.pipeline_arch.pipeline,ram='continued.ram.bin',explicit_fresh_architecture=True),indent=2)+'\n')
    (out/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(result='PASS',new_cases=report['new_cases'],registers=registers,next_boundary=stop)))


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--artifact-root',required=True);args=parser.parse_args()
    out=ROOT/'runs/sptm-return-registers'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ');out.mkdir(parents=True)
    try:run(args,out)
    except BaseException:(out/'failure.txt').write_text(traceback.format_exc());raise
