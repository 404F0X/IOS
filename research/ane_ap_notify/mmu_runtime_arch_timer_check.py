"""Cached same-reset architectural-timer prefix and new finite function ABIs."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,json,subprocess
from pathlib import Path
import mmu_runtime_timer_check as finite
from mmu_runtime_callbacks_check import Memory,load,fetch
from mmu_runtime_device_mapper_check import snapshot
from mmu_tlbi import Domain

U=C.c_uint64;OBJECT=0xda328
ACTION=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_uint,U)
class Call(C.Structure):
    _fields_=[('pc',U),('target',U),('arguments',U*4),('defined_argument_mask',U),('return_pc',U)]
class Callee(C.Structure):
    _fields_=[(k,U)for k in ('value','stop','missing','width')]+[('status',C.c_uint),('returned',C.c_uint)]
INVOKE=C.CFUNCTYPE(C.c_int,C.c_void_p,C.POINTER(Call),C.POINTER(Callee))
class Result(C.Structure):
    _fields_=[(k,U)for k in ('value','stop','missing','width','reads','writes','frequency_reads','actions','calls')]+[
        ('call',Call),('callee',Callee),('status',C.c_uint),('returned',C.c_uint)]

def plain(value):
    if isinstance(value,C.Structure):return {k:plain(getattr(value,k))for k,_ in value._fields_}
    if isinstance(value,C.Array):return [plain(x)for x in value]
    return value

def library(output):
    path=output/'arch-timer.so'
    subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
                    str(Path(__file__).with_name('mmu_runtime_arch_timer.c')),'-o',str(path)],check=True)
    lib=C.CDLL(str(path.resolve()))
    lib.runtime_arch_timer_reference.argtypes=[C.POINTER(U),finite.READ,finite.WRITE,finite.ARCH,ACTION,INVOKE,C.c_void_p,C.POINTER(Result)]
    return lib

def cached_prefix(args,lib):
    path=args.targets/'actual-finite-device-caller-6-code-94358.json.gz'
    target=load(path);source=load(args.targets/'source.json');raw=args.payload.read_bytes()
    memory=Memory(target,source,raw)
    memory.arch.values=copy.deepcopy(target['initial_architecture']['values'])
    memory.arch.inputs=copy.deepcopy(target['initial_architecture']['inputs'])
    domain=Domain.restore(target['initial_architecture']['translation_domain'])
    initial_bank=copy.deepcopy(memory.arch.values);writes=[];actions=[];strict=[];errors=[]
    finite.save(args.output/'cached-prefix-input.json',dict(source_target=str(path),entry=target['initial_frame'],
        initial_bank=initial_bank,clock_source=memory.arch.inputs.get('cntfrq_el0'),clock_native=False,
        scope='94358 command1 -> real self3d -> CNTP disable/DSB -> actual97784 entry',
        invoke_service=False,new_guest_instructions=0,Unicorn_runs=0))
    @finite.READ
    def read(_,pc,a,n,out):
        try:out[0]=int.from_bytes(memory.read(a,n),'little');return 1
        except KeyError as exc:strict.append(['read',pc,a,n,str(exc)]);return 0
        except Exception as exc:errors.append(['read',str(exc)]);return 0
    @finite.WRITE
    def write(_,pc,a,n,v):
        try:
            data=v.to_bytes(n,'little');memory.write(a,data);writes.append(['w',pc,a,n,data.hex()]);return 1
        except KeyError as exc:strict.append(['write',pc,a,n,str(exc)]);return 0
        except Exception as exc:errors.append(['write',str(exc)]);return 0
    @finite.ARCH
    def arch(_,pc,reg,out):
        assert(pc,reg)==(0x94394,1)
        if 'cntfrq_el0'not in memory.arch.inputs:return 0
        out[0]=memory.arch.inputs['cntfrq_el0'];actions.append(dict(pc=hex(pc),kind='CNTFRQ_EL0',value=hex(out[0])));return 1
    @ACTION
    def action(_,pc,kind,value):
        try:
            if(pc,kind)==(0x943ac,1):memory.arch.values['cntp_ctl_el0']=value
            elif(pc,kind)==(0x943b0,2):domain.dsb('sy')
            else:raise KeyError(('unbound architectural action',pc,kind))
            actions.append(dict(pc=hex(pc),kind=kind,value=hex(value)));return 1
        except Exception as exc:errors.append(['action',str(exc)]);return 0
    result=Result();regs=(U*31)(*(int(v,0)for v in target['initial_frame']['x']))
    status=lib.runtime_arch_timer_reference(regs,read,write,arch,action,INVOKE(),None,C.byref(result))
    finite.save(args.output/'cached-prefix-C.json.gz',dict(result=plain(result),writes=writes,actions=actions,strict=strict,errors=errors,
        ram_overlay=snapshot(memory),bank=memory.arch.values,translation_domain=domain.state()))
    assert not errors and not strict,(errors,strict)
    assert(status,result.stop,result.returned,result.calls)==(5,0x97784,0,1),plain(result)
    assert plain(result.call)==dict(pc=0x94498,target=0x97784,arguments=[0xd9f70,0x70000,0x94600,0xda328],defined_argument_mask=15,return_pc=0x9449c)
    expected=[r for r in target['accesses']if r[0]=='w'and not memory.stack(r[2])]
    assert writes==expected,(writes,expected)
    finals={int(r['address'],0):bytes.fromhex(r['data'])for r in target['ram_overlay']};compared=0
    for a,block in memory.blocks:
        if memory.stack(a):continue
        assert bytes(block)==finals[a],hex(a);compared+=len(block)
    assert memory.arch.values==target['architecture']['values']
    assert domain.state()==target['architecture']['translation_domain']
    delta=target['architecture']['events'][len(target['initial_architecture']['events']):]
    assert [(e['pc'],e['value'])for e in delta]==[(a['pc'],a['value'])for a in actions]
    report=dict(status='PASS_CACHED_ARCH_TIMER_TO_IRQ_REGISTRATION',source_target=str(path),
        ordered_nonstack_stores=len(writes),full_nonstack_RAM_bytes=compared,frequency_reads=result.frequency_reads,
        architectural_events=actions,call=plain(result.call),stop=hex(result.stop),
        cached_original_fetches=sum(fetch(r)for r in target['accesses']),new_guest_instructions=0,Unicorn_runs=0)
    finite.save(args.output/'cached-prefix-checks.json',report);return report

def executor():
    source=inspect.getsource(finite.target)
    old='if pc in (0x96bd4,0x946ac,0x94700,0x96ba4):'
    assert source.count(old)==1
    source=source.replace(old,'if pc in (0x97784,0x976b8,0x9783c):')
    old='status=4;missing={0x96bd4:0x9cd18,0x946ac:0xa52d0,0x94700:0xa57ec,0x96ba4:0x9f270}[pc];break'
    assert source.count(old)==1;source=source.replace(old,'status=5;missing=0;break')
    source=source.replace('if pc==0x94638:','if pc==0x94394:')
    source=source.replace('assert word==0xd53be008','assert word==0xd53be002')
    source=source.replace('uc.reg_write(REGS[8],frequency)','uc.reg_write(REGS[2],frequency)')
    old='elif pc in (0x94644,0x9466c,0x94670,0x94708):'
    insert='''elif pc in (0x943ac,0x943b0):
            kind=1 if pc==0x943ac else 2
            accepted=sum('action'in event for event in architecture)
            plan=call.get('events',[1,2])
            if accepted==len(plan):status=4;missing=kind;width=8 if kind==1 else 0;break
            assert plan[accepted]==kind
            assert word==(0xd51be228 if kind==1 else 0xd5033f9f)
            assert kind!=1 or uc.reg_read(REGS[8])==0
            architecture.append(dict(pc=hex(pc),action=kind,value=0,origin='explicit finite architectural-event acceptance'))
            uc.reg_write(UC_ARM64_REG_PC,pc+4)
        '''+old
    assert source.count(old)==1;source=source.replace(old,insert)
    namespace=dict(vars(finite),OBJECT=OBJECT);exec(compile(source,__file__+':existing-original-word-executor','exec'),namespace)
    return namespace['target']

def seed(raw,image,case):
    memory={}
    for a,n in ((OBJECT,0x50),(0xcdb58,0x50),(0xd9f70,8),(0xcdc98,0x50)):
        memory.update(enumerate(finite.read_va(raw,image['segments'],a,n),a))
    if case.get('auxiliary'):
        memory.update(enumerate(case['auxiliary'].to_bytes(4,'little'),OBJECT+0x20))
    for a,n in case.get('missing',[]):
        for j in range(n):memory.pop(a+j,None)
    return memory

def component_reference(lib,memory,call,frequency):
    writes=[];events=[];index=0
    @finite.READ
    def read(_,pc,a,n,out):
        if any(a+j not in memory for j in range(n)):return 0
        out[0]=int.from_bytes(bytes(memory[a+j]for j in range(n)),'little');return 1
    @finite.WRITE
    def write(_,pc,a,n,v):
        if any(a+j not in memory for j in range(n)):return 0
        data=v.to_bytes(n,'little');memory.update(enumerate(data,a));writes.append([hex(pc),hex(a),data.hex()]);return 1
    @finite.ARCH
    def arch(_,pc,reg,out):
        assert(pc,reg)==(0x94394,1)
        if frequency is None:return 0
        out[0]=frequency;return 1
    @ACTION
    def action(_,pc,kind,value):
        nonlocal index
        plan=call.get('events',[1,2])
        if index==len(plan):return 0
        assert plan[index]==kind;index+=1;events.append(dict(pc=hex(pc),action=kind,value=value));return 1
    result=Result();regs=(U*31)();regs[0]=OBJECT;regs[1]=1;regs[30]=finite.RETURN
    lib.runtime_arch_timer_reference(regs,read,write,arch,action,INVOKE(),None,C.byref(result))
    return plain(result)|dict(writes=writes,events=events)

def new_components(args,lib):
    raw=args.payload.read_bytes();image=finite.macho(raw);code={};words=[]
    ranges=((0x94358,0x944c0),(0xa58c8,0xa58dc),(0xa54f4,0xa5510),(0xa5068,0xa5070))
    cs=finite.Cs(finite.CS_ARCH_ARM64,finite.CS_MODE_ARM)
    for lo,hi in ranges:
        for ins in cs.disasm(finite.read_va(raw,image['segments'],lo,hi-lo),lo):
            code[ins.address]=bytes(ins.bytes);words.append([hex(ins.address),ins.bytes.hex(),ins.mnemonic,ins.op_str])
    finite.save(args.output/'source.json',dict(uuid=image['uuid'],words=words,native_clock_known=False,
        object=dict(address=hex(OBJECT),data=finite.read_va(raw,image['segments'],OBJECT,0x50).hex())))
    cases=[dict(name='single-irq',frequency=48000000),dict(name='fractional-MHz',frequency=32768),
        dict(name='dual-irq-prefix',frequency=12345678,auxiliary=0x70001),
        dict(name='missing-frequency',frequency=None),dict(name='missing-CNTP-event',frequency=10000000,events=[]),
        dict(name='missing-barrier-event',frequency=10000000,events=[1]),
        dict(name='missing-ratio-backing',frequency=10000000,missing=[(OBJECT+0x30,4)])]
    finite.save(args.output/'experiment.json',dict(hypothesis='new explicit94358 method ABIs reproduce self frequency fields, architectural-event order and first real IRQ-call arguments',
        standalone_flat_address_ABI=True,native_machine_resumed=False,callee_returns_supplied=0,cases=cases))
    execute=executor();rows=[]
    for case in cases:
        call=dict(entry=0x94358,x1=1,events=case.get('events',[1,2]))
        memory=seed(raw,image,case);model_memory=dict(memory);path=args.output/case['name']/'target.json.gz'
        if path.exists():
            target=finite.load_json(path);memory={a:b for a,b in finite.unpack(target['ram_overlay']).items()if not finite.STACK<=a<finite.STACK+0x10000}
        else:
            target=execute(code,memory,call,0x2c0,case['frequency'])
            finite.save(path,dict(function_ABI=call,frequency=case['frequency'],native_clock=False,**target))
        model=component_reference(lib,model_memory,call,case['frequency']);finite.save(path.with_name('reference.json'),model)
        assert memory==model_memory,(case['name'],'RAM')
        assert finite.flatten(target['writes'])==finite.flatten(model['writes']),(case['name'],'write order')
        for a,b in [('status','status'),('stop','stop'),('missing','missing'),('missing_size','width'),('frequency_reads','frequency_reads')]:
            assert target[a]==model[b],(case['name'],a,target[a],model[b])
        actions=[{k:event[k]for k in ('pc','action','value')}for event in target['architecture']if'action'in event]
        assert actions==model['events'],case['name']
        if model['status']==5:
            actual=[int(v,0)for v in target['frame']['x'][:4]]
            assert model['call']['arguments']==actual
            assert model['call']['return_pc']==int(target['frame']['x'][30],0)
        rows.append(dict(case=case['name'],status=model['status'],stop=hex(model['stop']),
            original_instructions=len(target['trace']),call=model['call'],actions=model['events']))
    return rows

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--payload',type=Path,required=True);parser.add_argument('--targets',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True);args=parser.parse_args();args.output.mkdir(parents=True,exist_ok=True)
    if(args.output/'checks.json').exists():print((args.output/'checks.json').read_text());return
    lib=library(args.output);cached=cached_prefix(args,lib);rows=new_components(args,lib)
    report=dict(status='PASS_ARCH_TIMER_COMMAND1_PREFIX',cached_same_reset=cached,
        new_function_ABIs=len(rows),new_original_instructions=sum(r['original_instructions']for r in rows),
        parent_guest_replayed=0,main_runtime_guest_invocations=0,native_clock_known=False,cases=rows)
    finite.save(args.output/'checks.json',report)
    print(json.dumps({k:v for k,v in report.items()if k not in('cases','cached_same_reset')},indent=2))

if __name__=='__main__':main()
