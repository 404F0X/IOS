"""New finite clock-mux ABIs and cached actual same-reset C comparison."""
from __future__ import annotations
import argparse,ctypes as C,json,subprocess
from pathlib import Path
import mmu_runtime_timer_check as t

U=C.c_uint64
class Call(C.Structure):_fields_=[('pc',U),('target',U),('arguments',U*4),('defined_argument_mask',U),('return_pc',U)]
class Callee(C.Structure):_fields_=[(n,U)for n in ('value','stop','missing','width')]+[('status',C.c_uint),('returned',C.c_uint)]
class Result(C.Structure):
    _fields_=[(n,U)for n in ('value','stop','missing','width','daif','reads','writes','calls')]+[('call',Call),('callee',Callee),('status',C.c_uint),('returned',C.c_uint)]
INVOKE=C.CFUNCTYPE(C.c_int,C.c_void_p,C.POINTER(Call),C.POINTER(Callee))
OBJECT=0xd9fd0
RANGES=t.RANGES+((0x99b98,0x99d70),(0xa55cc,0xa55d8),(0xa50ac,0xa50bc),
    (0xa512c,0xa5144),(0xa53d4,0xa5400),(0xa58dc,0xa58f0),(0x9e060,0x9e124),
    (0xa568c,0xa569c),(0xa589c,0xa58a4),(0xa5234,0xa523c),(0xa50d8,0xa50e0))

def put(memory,address,value,width=8):memory.update(enumerate(value.to_bytes(width,'little'),address))

def seed(raw,image,case):
    memory=t.seed(raw,image)
    for object in (0xd9d08,0xda328,OBJECT):
        memory.update(enumerate(t.read_va(raw,image['segments'],object,0x80),object))
        vt=int.from_bytes(bytes(memory[object+j]for j in range(8)),'little')
        memory.update(enumerate(t.read_va(raw,image['segments'],vt,0x80),vt))
    memory.update({OBJECT+j:0 for j in range(0x20,0x70)})
    memory.update(enumerate(t.read_va(raw,image['segments'],0xb424e,8),0xb424e))
    put(memory,0xd9d08+0x18,1,1);put(memory,0xd9d08+0x20,48000000,4)
    put(memory,0xd9d08+0x38,0);put(memory,0xd9d08+0x58,48,4)
    put(memory,0xd9d08+0x5c,0,1);put(memory,0xd9d08+0x5d,0,1)
    for offset,width,value in case.get('fields',[]):put(memory,OBJECT+offset,value,width)
    for address,width in case.get('missing',[]):
        for j in range(width):memory.pop(address+j,None)
    return memory

def cases():
    def row(name,command,**kw):return dict(name=name,command=command,**kw)
    return [row('initialize-defaults',1),row('preserve-explicit-fallbacks',1,fields=[(0x38,8,0x1234),(0x40,8,0x5678)]),
        row('command2',2),row('command3',3),row('scheduler-deadline-boundary',4),row('no-clock-no-event',5),
        row('reserved6',6),row('reserved7',7),row('query-vtable',8,x2=3,x3=t.OUTPUT),
        row('query-missing-output',8,x2=3,x3=0),row('outside-zero',0),row('outside-nine',9),
        row('command-is-u32',0x100000001),row('missing-first-fallback',1,missing=[(OBJECT+0x38,8)]),
        row('initialize-reference-clock',1,fields=[(0x20,8,0xd9d08),(0x30,4,1)],counter=[48000000,48000048]),
        row('initialize-event-clock',1,fields=[(0x28,8,0xd9d08)]),
        row('clock-get-missing-counter',1,fields=[(0x20,8,0xd9d08),(0x30,4,1)]),
        row('reconcile-normal',5,fields=[(0x20,8,0xd9d08),(0x38,8,0xd9d08),(0x48,8,10)],counter=[4800,4801,4802]),
        row('reconcile-delta',5,x2=0x10,fields=[(0x20,8,0xd9d08),(0x38,8,0xd9d08),(0x30,4,1),(0x48,8,10),(0x58,8,90),(0x60,8,95)],counter=[4800,4801,4802]),
        row('reconcile-reset-clock',5,fields=[(0x20,8,0xd9d08),(0x38,8,0xd9d08),(0x30,4,1),(0x48,8,10)],counter=[4800,4801,4802,4803]),
        row('architectural-event-initialization-boundary',1,fields=[(0x28,8,0xda328)])]

def reference(lib,memory,call,daif,initial_frame=None):
    writes=[];samples=list(call.get('counter',[]));used=0;frequency_reads=0
    @t.READ
    def read(_,pc,a,n,out):
        if any(a+j not in memory for j in range(n)):return 0
        out[0]=int.from_bytes(bytes(memory[a+j]for j in range(n)),'little');return 1
    @t.WRITE
    def write(_,pc,a,n,v):
        if any(a+j not in memory for j in range(n)):return 0
        data=v.to_bytes(n,'little');memory.update(enumerate(data,a));writes.append([hex(pc),hex(a),data.hex()]);return 1
    @t.ARCH
    def arch(_,pc,reg,out):
        nonlocal used,frequency_reads
        if reg==1:out[0]=48000000;frequency_reads+=1
        else:
            if used==len(samples):return 0
            out[0]=samples[used];used+=1
        return 1
    @INVOKE
    def invoke(_,item,result):return 0
    if initial_frame:
        values=[int(v,16)for v in initial_frame['x']];sp=int(initial_frame['sp'],16)
    else:
        values=[0x1110000000000000+i for i in range(31)]
        values[:4]=[OBJECT,call['x1'],call.get('x2',0),call.get('x3',0)];values[30]=t.RETURN;sp=t.SP
    regs=(U*31)(*values);result=Result()
    if call['entry']==0x9ccb0:
        lib.runtime_clock_deadline_reference(call.get('output',t.OUTPUT),t.RETURN,daif,read,write,arch,invoke,None,C.byref(result))
    else:lib.runtime_clock_mux_reference(regs,sp,daif,read,write,arch,invoke,None,C.byref(result))
    observed={n:int(getattr(result,n))for n in ('value','stop','missing','width','daif','reads','writes','calls','status','returned')}
    observed.update(ordered_writes=writes,counter_reads=used,frequency_reads=frequency_reads,
        call=dict(pc=hex(result.call.pc),target=hex(result.call.target),arguments=list(result.call.arguments),mask=result.call.defined_argument_mask),
        callee={n:int(getattr(result.callee,n))for n,_ in Callee._fields_})
    return observed

def main_case(args,lib):
    import mmu_runtime_peripherals as runtime
    stage='actual-finite-device-caller-11-code-99b98'
    target,bus,arch,_,_=runtime.restore_checkpoint(args.payload,args.artifact_root,args.parent,stage)
    bus.bytes=runtime.boot.unpack(target['initial_ram']);arch.restore(target['initial_architecture'])
    before=bus.device_io.state();writes=[];errors=[]
    @t.READ
    def read(_,pc,a,n,out):
        try:bus.pc=pc;out[0]=int.from_bytes(bus.read(a,n),'little');return 1
        except Exception as exc:errors.append(repr(exc));return 0
    @t.WRITE
    def write(_,pc,a,n,v):
        try:bus.pc=pc;bus.write(a,v.to_bytes(n,'little'));writes.append([hex(pc),hex(a),v.to_bytes(n,'little').hex()]);return 1
        except Exception as exc:errors.append(repr(exc));return 0
    @t.ARCH
    def arch_read(_,pc,reg,out):errors.append(('unexpected architecture',pc,reg));return 0
    @INVOKE
    def invoke(_,call,result):errors.append(('unexpected callee',call.contents.target));return 0
    frame=target['initial_frame'];regs=(U*31)(*(int(v,16)for v in frame['x']));result=Result()
    runtime.pool.write(args.output/'actual-input.json',dict(source=str(args.parent/(stage+'.json.gz')),frame=frame,
        scope='99b98 function and two nonstack stores; following caller reaches97b84 without another nonstack store',guest_replay=0))
    status=lib.runtime_clock_mux_reference(regs,int(frame['sp'],16),arch.values['daif'],read,write,arch_read,invoke,None,C.byref(result))
    actual=[[hex(e[1]),hex(e[2]),e[4]]for e in target['accesses']if e[0]=='w'and not 0xdaa70<=e[2]<0xeba70]
    nonstack=lambda ram:{a:b for a,b in ram.items()if not 0xdaa70<=a<0xeba70}
    observed=dict(status=status,value=result.value,stop=hex(result.stop),writes=writes,errors=errors,
        ram_overlay=runtime.pool.pack_overlay({},bus.bytes),Device_state=bus.device_io.state())
    runtime.pool.write(args.output/'actual-C-observed.json.gz',observed)
    assert status==0 and result.returned and result.value==0 and result.stop==int(frame['x'][30],16),observed.keys()
    assert not errors and writes==actual
    assert nonstack(bus.bytes)==nonstack(runtime.boot.unpack(target['ram_overlay']))
    assert bus.device_io.state()==before==target['device_io']
    return dict(status='PASS_ACTUAL_SAME_RESET_CLOCK_MUX',nonstack_RAM_bytes=len(nonstack(bus.bytes)),ordered_stores=len(writes),
        return_pc=hex(result.stop),guest_replay=0,Device_state_equal=True)

def deadline_cases():
    return [
        dict(name='empty-queue',head=0),dict(name='head-conversion',ticks=48000048),
        dict(name='fractional-deadline',ticks=95),dict(name='u64-conversion',ticks=t.MASK),
        dict(name='missing-head-pointer',missing=[(0xda248,8)]),
        dict(name='missing-head-timestamp',missing=[(0x600090,8)]),
        dict(name='missing-output',output=0),dict(name='missing-conversion-ratio',missing=[(0xd9d08+0x58,4)]),
        dict(name='missing-lock',missing=[(0x50aac8,4)]),
        dict(name='occupied-lock-is-not-released',lock=7),
        dict(name='irq-enabled-empty',head=0,daif=0),dict(name='irq-enabled-head',daif=0),
        dict(name='irq-accounting',daif=0,accounting=True,counter=[100,160]),
        dict(name='irq-accounting-counter-exhausted',daif=0,accounting=True,counter=[100]),
        dict(name='irq-accounting-missing-total',daif=0,accounting=True,counter=[100,160],missing=[(0x5e0028,8)]),
        dict(name='mux-command4-empty',mux=True,head=0),dict(name='mux-command4-head',mux=True),
        dict(name='mux-command4-reference-clock',mux=True,fields=[(0x20,8,0xd9d08),(0x38,8,0xd9d08)],counter=[96000048]),
        dict(name='mux-command4-event-boundary',mux=True,fields=[(0x28,8,0xda328)]),
    ]

def deadline_check(args,lib,raw,image):
    import mmu_runtime_timer_accounting_check as accounting
    output=args.output/'deadline';output.mkdir(parents=True,exist_ok=True)
    plans=deadline_cases()
    t.save(output/'experiment.json',dict(hypothesis='Actual9ccb0 produces the earliest deadline through live lock, head, conversion and output writes, and command4 consumes that actual result',
        input_origin='new serialized function ABIs; finite software DAIF/counter and explicit queue/lock/accounting fields',
        plans=plans,old_function_guest_replay=0,parent_guest_replay=0,callee_return_services=0))
    code={};words=[]
    for a,b in RANGES+accounting.EXTRA+((0x9ccb0,0x9cd18),(0x9c850,0x9c85c),(0x9c95c,0x9c968),
        (0x968a4,0x96900),(0xa5120,0xa512c),(0xa5068,0xa5074)):
        for i in t.Cs(t.CS_ARCH_ARM64,0).disasm(t.read_va(raw,image['segments'],a,b-a),a):
            code[i.address]=bytes(i.bytes);words.append([hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str])
    t.save(output/'source.json',dict(uuid=image['uuid'],words=words))
    lib.runtime_clock_deadline_reference.argtypes=[U,U,U,t.READ,t.WRITE,t.ARCH,INVOKE,C.c_void_p,C.POINTER(Result)]
    rows=[]
    for plan in plans:
        t.OBJECT=OBJECT
        memory=seed(raw,image,dict(fields=plan.get('fields',[])))
        put(memory,0x50aac8,plan.get('lock',0),4);put(memory,0xda248,plan.get('head',0x600080))
        put(memory,0x600090,plan.get('ticks',48000048));put(memory,0xb0380,4 if plan.get('accounting')else 0,1)
        if plan.get('accounting'):
            memory.update({0x5e0000+j:0xcc for j in range(0x40)})
            put(memory,0x50ab18,0x5e0000);put(memory,0x5e0020,0);put(memory,0x5e0028,5);put(memory,0x5e0038,6)
            put(memory,0x50ab09,0,1)
        for address,width in plan.get('missing',[]):
            for j in range(width):memory.pop(address+j,None)
        call=dict(entry=0x99b98 if plan.get('mux')else 0x9ccb0,x1=4,output=plan.get('output',t.OUTPUT),counter=plan.get('counter',[]))
        t.OBJECT=OBJECT if plan.get('mux')else call['output']
        target_path=output/(plan['name']+'-target.json.gz')
        if target_path.exists():target=t.load_json(target_path)
        else:
            target=accounting.active_target()(code,memory,call,plan.get('daif',0x80),48000000)
            t.save(target_path,target)
        before=t.unpack(target['initial_ram']);observed=reference(lib,before,call,plan.get('daif',0x80))
        t.save(output/(plan['name']+'-C.json'),observed)
        status=observed['callee']['status']if observed['status']==5 and observed['callee']['status']else observed['status']
        assert status==target['status'],(plan['name'],'status',observed,target['status'])
        assert observed['stop']==target['stop'],(plan['name'],'stop',observed,target['stop'])
        if not status:assert observed['value']==target['value'],(plan['name'],'return',observed,target['value'])
        elif status!=5:assert observed['missing']==target['missing']and observed['width']==target['missing_size'],(plan['name'],'missing',observed,target['missing'])
        nonstack=lambda m:{a:b for a,b in m.items()if not t.STACK<=a<t.STACK+0x10000}
        assert nonstack(before)==nonstack(t.unpack(target['ram_overlay'])),(plan['name'],'RAM')
        assert t.flatten(observed['ordered_writes'])==t.flatten(target['writes']),(plan['name'],'ordered writes')
        assert observed['daif']==target['daif']and observed['counter_reads']==target['counter_reads'],(plan['name'],'architecture',observed,target['daif'])
        rows.append(dict(case=plan['name'],status=status,instructions=len(target['trace']),counter_reads=observed['counter_reads']))
    report=dict(status='PASS_CLOCK_DEADLINE_PRODUCER_AND_MUX',cases=rows,new_function_instructions=sum(r['instructions']for r in rows),
        old_function_guest_replay=0,parent_guest_replay=0,deadline_output_services=0,callee_return_services=0)
    t.save(output/'checks.json',report);print(json.dumps({k:v for k,v in report.items()if k!='cases'},indent=2))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name,value in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
        ('artifact-root','../recovered-artifacts'),('parent','../../ane-mmu-runtime-peripherals'),('output','../../ane-mmu-runtime-clock-mux')]:parser.add_argument('--'+name,type=Path,default=Path(value))
    parser.add_argument('--deadline',action='store_true',help='only new9ccb0 and command4 behavior; preserve old21 targets/checks')
    args=parser.parse_args();args.output.mkdir(parents=True,exist_ok=True)
    if not args.deadline and(args.output/'checks.json').exists():
        print(json.dumps(dict(status='BASELINE_ALREADY_SAVED',next='--deadline',guest_instructions=0)));return
    if not args.deadline:
        t.save(args.output/'experiment.json',dict(hypothesis='Actual99b98 switch and clock wrapper arithmetic match independent C on finite function ABIs and the saved same-reset constructor',
            cases=cases(),parent_guest_replay=0,native_hardware_observations=False,unknown_callees='strict target-entry stop; no return services'))
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(Path(__file__).with_name('mmu_runtime_clock_mux.c')),
        str(Path(__file__).with_name('mmu_runtime_timer.c')),'-o',str(args.output/'reference.so')]
    build=subprocess.run(command,text=True,capture_output=True);(args.output/'build.log').write_text(build.stdout+build.stderr)
    assert not build.returncode,build.stderr
    lib=C.CDLL(str((args.output/'reference.so').resolve()))
    lib.runtime_clock_mux_reference.argtypes=[C.POINTER(U),U,U,t.READ,t.WRITE,t.ARCH,INVOKE,C.c_void_p,C.POINTER(Result)]
    raw=args.payload.read_bytes();image=t.macho(raw);code={};words=[]
    if args.deadline:deadline_check(args,lib,raw,image);return
    for a,b in RANGES:
        for i in t.Cs(t.CS_ARCH_ARM64,0).disasm(t.read_va(raw,image['segments'],a,b-a),a):
            code[i.address]=bytes(i.bytes);words.append([hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str])
    t.save(args.output/'source.json',dict(uuid=image['uuid'],words=words))
    t.OBJECT=OBJECT;rows=[]
    for case in cases():
        call=dict(entry=0x99b98,x1=case['command'],x2=case.get('x2',0),x3=case.get('x3',0),counter=case.get('counter',[]))
        path=args.output/(case['name']+'-target.json.gz')
        if path.exists():target=t.load_json(path)
        else:
            target=t.target(code,seed(raw,image,case),call,0x80,48000000);t.save(path,target)
        memory=t.unpack(target['initial_ram']);observed=reference(lib,memory,call,0x80)
        t.save(args.output/(case['name']+'-C.json'),observed)
        status=observed['callee']['status']if observed['status']==5 and observed['callee']['status']else observed['status']
        assert status==target['status'],(case['name'],'status',observed,target['status'])
        assert observed['stop']==target['stop'],(case['name'],'stop',observed,target['stop'])
        if not status:assert observed['value']==target['value'],(case['name'],'X0',observed,target['value'])
        elif status!=5:assert observed['missing']==target['missing']and observed['width']==target['missing_size'],(case['name'],'missing',observed,target['missing'])
        nonstack=lambda m:{a:b for a,b in m.items()if not t.STACK<=a<t.STACK+0x10000}
        assert nonstack(memory)==nonstack(t.unpack(target['ram_overlay'])),(case['name'],'RAM')
        assert t.flatten(observed['ordered_writes'])==t.flatten(target['writes']),(case['name'],'ordered stores')
        assert observed['daif']==target['daif']and observed['counter_reads']==target['counter_reads']and observed['frequency_reads']==target['frequency_reads']
        rows.append(dict(case=case['name'],instructions=len(target['trace']),status=status,calls=observed['calls']))
    actual=main_case(args,lib)
    report=dict(status='PASS_CLOCK_MUX_FUNCTIONS_AND_SAME_RESET',cases=rows,new_function_instructions=sum(r['instructions']for r in rows),
        same_reset=actual,parent_guest_replay=0,callee_return_services=0)
    t.save(args.output/'checks.json',report);print(json.dumps({k:v for k,v in report.items()if k!='cases'},indent=2))

if __name__=='__main__':main()
