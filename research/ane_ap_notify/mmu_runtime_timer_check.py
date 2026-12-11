"""Finite original-word timer function ABIs; no main-runtime guest replay."""
from __future__ import annotations
import argparse,ctypes as C,gzip,json,subprocess,sys
from pathlib import Path

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'ane'))
sys.path.insert(0,str(HERE.parent))
from ane_inspect import macho
from ipc_buffer_validation import read_va
from ane_thread_switch.machine import SwitchState
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn.arm64_const import *

MASK=(1<<64)-1
OBJECT,OUTPUT,STACK,SP,RETURN=0xd9d08,0x600000,0x800000,0x80ff00,0x900000
RANGES=((0x94630,0x94718),(0x96b84,0x96c00),(0x99950,0x99b98),
        (0x936d0,0x93828),(0xa5038,0xa5150),(0xa51d8,0xa51e4),
        (0xa5260,0xa5274),(0xa54f4,0xa5510),(0xa5518,0xa5524),
        (0xa55cc,0xa55d8),(0xa5600,0xa560c),(0xa57d0,0xa57d8),
        (0xa5858,0xa5860),(0xa58a4,0xa58ac))
REGS=[globals()['UC_ARM64_REG_X'+str(i)]for i in range(29)]+[UC_ARM64_REG_X29,UC_ARM64_REG_X30]
U=C.c_uint64
READ=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,C.c_uint,C.POINTER(U))
WRITE=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,C.c_uint,U)
ARCH=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_uint,C.POINTER(U))
class Result(C.Structure):
    _fields_=[(s,U)for s in ('value','stop','missing','missing_size','daif',
                           'counter_reads','frequency_reads','external_arg0','external_arg1')]+[('status',C.c_uint)]

def save(path,data):
    path.parent.mkdir(parents=True,exist_ok=True)
    text=json.dumps(data,ensure_ascii=False,separators=(',',':'))
    if path.suffix=='.gz':
        with gzip.open(path,'wt',encoding='utf-8')as f:f.write(text)
    else:path.write_text(text,encoding='utf-8')

def pack(memory):
    rows=[];start=None;previous=None;data=bytearray()
    for a in sorted(memory):
        if previous is None or a!=previous+1:
            if start is not None:rows.append(dict(address=hex(start),data=data.hex()))
            start=a;data=bytearray()
        data.append(memory[a]);previous=a
    if start is not None:rows.append(dict(address=hex(start),data=data.hex()))
    return rows

def unpack(rows):
    return {int(row['address'],0)+j:b for row in rows for j,b in enumerate(bytes.fromhex(row['data']))}

def load_json(path):
    if path.suffix=='.gz':
        with gzip.open(path,'rt',encoding='utf-8')as f:return json.load(f)
    return json.loads(path.read_text())

def seed(raw,image,overrides=None):
    memory={}
    for a,n in ((OBJECT,0x60),(0xcdaa0,0x40),(0xda9f3,12),(0xb0380,1),(0xb4246,8)):
        memory.update(enumerate(read_va(raw,image['segments'],a,n),a))
    # Serialized cold class function ABI. These S_ZEROFILL accounting bytes
    # are a declared inactive consumer, not a live machine's accounting state.
    memory.update({0x50ab18+i:0 for i in range(8)})
    memory.update({OUTPUT+i:0xcc for i in range(8)})
    for offset,width,value in overrides or ():
        memory.update(enumerate(value.to_bytes(width,'little'),OBJECT+offset))
    return memory

def frame(uc):
    return dict(x=[hex(uc.reg_read(r))for r in REGS],pc=hex(uc.reg_read(UC_ARM64_REG_PC)),
                sp=hex(uc.reg_read(UC_ARM64_REG_SP)),nzcv=hex(uc.reg_read(UC_ARM64_REG_NZCV)),
                q=[hex(uc.reg_read(globals()['UC_ARM64_REG_Q'+str(i)]))for i in range(32)])

class Missing(Exception):pass

def target(code,memory,call,daif,frequency,resume=None):
    initial=dict(memory)
    initial.update({STACK+i:0xcc for i in range(0x10000)})
    live=dict(initial);writes=[];reads=[];trace=[];architecture=[]
    if resume:
        initial=unpack(resume['initial_ram']);live=unpack(resume['ram_overlay'])
        writes=list(resume['writes']);reads=list(resume['reads'])
        trace=list(resume['trace']);architecture=list(resume['architecture'])
    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    uc.mem_map(0,0x601000);uc.mem_map(STACK,0x10000);uc.mem_map(RETURN,0x1000)
    for p,b in code.items():uc.mem_write(p,b)
    for row in pack(live):uc.mem_write(int(row['address'],0),bytes.fromhex(row['data']))
    for i,r in enumerate(REGS):uc.reg_write(r,0x1110000000000000+i)
    for i,v in enumerate((OBJECT,call.get('x1',0),call.get('x2',0),call.get('x3',0))):uc.reg_write(REGS[i],v)
    uc.reg_write(UC_ARM64_REG_SP,SP);uc.reg_write(REGS[29],SP)
    uc.reg_write(REGS[30],RETURN);uc.reg_write(UC_ARM64_REG_PC,call['entry'])
    uc.reg_write(UC_ARM64_REG_NZCV,0)
    state=SwitchState(sp_el0=SP,sp_el1=0,daif=daif,tpidrro_el0=0,cpacr_el1=0,fpsr=0,fpcr=0)
    samples=list(call.get('counter',[]));used=0;freq_reads=0;status=0;missing=0;width=0
    if resume:
        saved=resume['frame']
        for i,r in enumerate(REGS):uc.reg_write(r,int(saved['x'][i],0))
        for key,reg in [('pc',UC_ARM64_REG_PC),('sp',UC_ARM64_REG_SP),('nzcv',UC_ARM64_REG_NZCV)]:uc.reg_write(reg,int(saved[key],0))
        for i,value in enumerate(saved['q']):uc.reg_write(globals()['UC_ARM64_REG_Q'+str(i)],int(value,0))
        state.daif=resume['daif'];used=resume['counter_reads'];freq_reads=resume['frequency_reads']
    def memory_access(machine,access,address,size,value,user):
        nonlocal status,missing,width
        pc=machine.reg_read(UC_ARM64_REG_PC)
        if any(address+j not in live for j in range(size)):
            status=1 if access==16 else 2;missing=address;width=size
            raise Missing()
        if access==16:
            reads.append([hex(pc),hex(address),size,bytes(live[address+j]for j in range(size)).hex()])
        else:
            data=(value&((1<<(size*8))-1)).to_bytes(size,'little')
            live.update(enumerate(data,address));writes.append([hex(pc),hex(address),data.hex()])
    uc.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,memory_access)
    initial_frame=resume['initial_frame']if resume else frame(uc)
    for _ in range(3000):
        pc=uc.reg_read(UC_ARM64_REG_PC)
        if pc==RETURN:break
        if pc in (0x96bd4,0x946ac,0x94700,0x96ba4):
            status=4;missing={0x96bd4:0x9cd18,0x946ac:0xa52d0,0x94700:0xa57ec,0x96ba4:0x9f270}[pc];break
        if pc not in code:status=5;missing=pc;break
        word=int.from_bytes(code[pc],'little')
        if pc==0x94638:
            if frequency is None:status=3;missing=1;width=8;break
            assert word==0xd53be008
            uc.reg_write(REGS[8],frequency);freq_reads+=1
            architecture.append(dict(pc=hex(pc),register='CNTFRQ_EL0',value=hex(frequency),source='explicit-software-frequency'))
            uc.reg_write(UC_ARM64_REG_PC,pc+4)
        elif pc in (0x94644,0x9466c,0x94670,0x94708):
            if pc==0x94644:
                if used==len(samples):status=3;missing=2;width=8;break
                state.cntpct_el0=samples[used];used+=1
            value=state.operation(pc,word,0,0)
            if pc in (0x94644,0x9466c):uc.reg_write(REGS[8],value)
            architecture.append(state.operations[-1]);uc.reg_write(UC_ARM64_REG_PC,pc+4)
        else:
            try:uc.emu_start(pc,RETURN,count=1)
            except Missing:break
        trace.append([hex(pc),code[pc].hex()])
    else:raise AssertionError('finite function ABI instruction budget exceeded')
    final=frame(uc);stop=int(final['pc'],0)
    if status==0:assert stop==RETURN
    # Whole callee-saved bank and caller stack pointer must survive each return.
    if status==0:
        assert final['x'][19:30]==initial_frame['x'][19:30]
        assert int(final['sp'],0)==SP
    nonstack={a:b for a,b in live.items()if not STACK<=a<STACK+0x10000}
    memory.clear();memory.update(nonstack)
    return dict(status=status,stop=stop,missing=missing,missing_size=width,
                value=uc.reg_read(REGS[0]),daif=state.daif,counter_reads=used,frequency_reads=freq_reads,
                initial_frame=initial_frame,frame=final,initial_ram=pack(initial),ram_overlay=pack(live),
                writes=writes,reads=reads,architecture=architecture,trace=trace)

def reference(lib,memory,call,daif,frequency):
    writes=[];arch_rows=[];samples=list(call.get('counter',[]));used=0
    @READ
    def read(_,pc,a,n,out):
        if any(a+j not in memory for j in range(n)):return 0
        out[0]=int.from_bytes(bytes(memory[a+j]for j in range(n)),'little');return 1
    @WRITE
    def write(_,pc,a,n,v):
        if any(a+j not in memory for j in range(n)):return 0
        data=v.to_bytes(n,'little');memory.update(enumerate(data,a));writes.append([hex(pc),hex(a),data.hex()]);return 1
    @ARCH
    def arch(_,pc,reg,out):
        nonlocal used
        if reg==1:
            if frequency is None:return 0
            value=frequency
        else:
            if used==len(samples):return 0
            value=samples[used];used+=1
        out[0]=value;arch_rows.append([hex(pc),reg,hex(value)]);return 1
    result=Result()
    ret=lib.runtime_timer_reference(call['entry'],OBJECT,call.get('x1',0),call.get('x2',0),call.get('x3',0),
                                     RETURN,daif,read,write,arch,None,C.byref(result))
    assert ret==result.status
    return {name:getattr(result,name)for name,_ in Result._fields_}|dict(writes=writes,architecture=arch_rows)

def flatten(writes):
    return [(pc,int(a,0)+j,b)for pc,a,data in writes for j,b in enumerate(bytes.fromhex(data))
            if not STACK<=int(a,0)+j<STACK+0x10000]

def command(n,a=0,b=0,**kw):return dict(entry=0x94630,x1=n,x2=a,x3=b,**kw)
def method(pc,a=0,**kw):return dict(entry=pc,x1=a,**kw)

def cases():
    return [
        dict(name='continuous-offset-and-conversion',frequency=48000000,daif=0x80,calls=[
            command(1),method(0x94644,counter=[100]),method(0x99b4c,48000000),method(0x99b70,500000),
            method(0x99a9c,2000,counter=[110,112]),method(0x94644,counter=[130]),
            command(4,counter=[140]),command(5,counter=[150,153]),method(0x94644,counter=[160]),
            command(0x3d,32768),method(0x99b4c,32768),method(0x99b70,500000),
            command(3),command(2),command(8,3,OUTPUT),command(6),command(7),command(0xffffffff)]),
        dict(name='negative-offset-mode-and-irq',frequency=12345678,daif=0,calls=[
            command(1),method(0x99a9c,2,counter=[120,125]),method(0x94644,counter=[130]),
            command(0x3e,1),method(0x99a9c,1,counter=[150,155]),method(0x94644,counter=[200]),
            command(0x3e,0),command(3),method(0x94644,counter=[MASK]),command(1)]),
        dict(name='modular-products-and-zero-divisor',frequency=None,daif=0x80,calls=[
            command(0x3d,3),method(0x99b4c,MASK),method(0x99b70,MASK),
            command(0x3d,0),method(0x99b4c,123),method(0x99b70,MASK)]),
        dict(name='missing-frequency',frequency=None,daif=0x80,calls=[command(1)]),
        dict(name='missing-counter',frequency=None,daif=0x80,calls=[method(0x94644)]),
        dict(name='second-counter-exhausted',frequency=32768,daif=0x80,calls=[
            command(1),method(0x99a9c,200,counter=[100])]),
        dict(name='inherited-mapper-boundary',frequency=10000000,daif=0x80,
             overrides=[(8,8,0x12340000),(0x10,8,0)],calls=[command(1)]),
        dict(name='missing-query-output',frequency=None,daif=0x80,calls=[command(8,3,0)]),
        dict(name='nondefault-class-configuration',frequency=2000000,daif=0x80,
             overrides=[(0x24,4,3)],calls=[command(1),method(0x99b4c,5),method(0x99b70,3)]),
        dict(name='pure-virtual-panic-boundary',frequency=None,daif=0x80,calls=[method(0x96b84)]),
        dict(name='positive-offset-u64-wrap',frequency=1000000,daif=0x80,calls=[
            command(1),method(0x99a9c,MASK,counter=[100,101]),method(0x94644,counter=[105])]),
        dict(name='negative-offset-counter-wrap',frequency=1000000,daif=0x80,calls=[
            command(1),method(0x99a9c,0,counter=[MASK-5,MASK-4]),method(0x94644,counter=[3])]),
    ]

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--payload',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();args.output.mkdir(parents=True,exist_ok=True)
    checks=args.output/'checks.json'
    if checks.exists()and json.loads(checks.read_text())['status']=='PASS_TIMER_FUNCTION_LIFECYCLES'and json.loads(checks.read_text())['new_function_calls']==sum(len(c['calls'])for c in cases()):
        print(checks.read_text());return
    save(args.output/'experiment.json',dict(hypothesis='Actual timer methods agree with independent object/time arithmetic over one continuous cold-class memory lifecycle',
        native_machine_resumed=False,parent_guest_replayed=0,software_inputs='explicit finite CNTFRQ/CNTPCT and DAIF; unpatched file timer object and offset patchbay; cold inactive IRQ accounting',
        success='all object/output bytes and ordered writes, X0 return, strict PC/inputs, DAIF and counter consumption agree',
        cases=cases()))
    raw=args.payload.read_bytes();image=macho(raw);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    code={};words=[]
    for start,end in RANGES:
        for instruction in cs.disasm(read_va(raw,image['segments'],start,end-start),start):
            code[instruction.address]=bytes(instruction.bytes)
            words.append([hex(instruction.address),instruction.bytes.hex(),instruction.mnemonic,instruction.op_str])
    save(args.output/'source.json',dict(uuid=image['uuid'],payload=str(args.payload),words=words,
        timer_object=dict(address=hex(OBJECT),data=read_va(raw,image['segments'],OBJECT,0x60).hex()),
        offset_patchbay=dict(address='0xda9f3',data=read_va(raw,image['segments'],0xda9f3,12).hex()),
        architectural_semantics='ane_thread_switch.machine.SwitchState.operation at exact94644/9466c/94670/94708; new explicit CNTFRQ at94638',
        native_clock_frequency_known=False,raw_native_clock_samples_imported=0))
    library=args.output/'reference.so'
    subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'mmu_runtime_timer.c'),'-o',str(library)],check=True)
    lib=C.CDLL(str(library.resolve()))
    lib.runtime_timer_reference.argtypes=[U]*7+[READ,WRITE,ARCH,C.c_void_p,C.POINTER(Result)]
    lib.runtime_timer_reference.restype=C.c_int
    rows=[];total=0
    for case in cases():
        memory=seed(raw,image,case.get('overrides'));model_memory=dict(memory);daif=case['daif']
        for index,call in enumerate(case['calls']):
            assert memory==model_memory
            initial=dict(memory)
            path=args.output/case['name']/f'{index:02d}-target.json.gz'
            prior_target=load_json(path)if path.exists()else None
            same_input=prior_target and prior_target['function_ABI']==call and prior_target['frequency']==case['frequency'] and prior_target['initial_daif']==daif and {a:b for a,b in unpack(prior_target['initial_ram']).items()if not STACK<=a<STACK+0x10000}==initial
            if same_input:
                actual=prior_target
                if actual['status']==5 and actual['missing']in code:
                    save(path.with_name(f'{index:02d}-codegap-{actual["missing"]:x}.json.gz'),actual)
                    actual=target(code,memory,call,daif,case['frequency'],resume=actual)
                    save(path,dict(lifecycle=case['name'],function_ABI=call,frequency=case['frequency'],initial_daif=daif,
                                   native_clock=False,parent_guest_replay=0,**actual))
                else:
                    memory=unpack(actual['ram_overlay']);memory={a:b for a,b in memory.items()if not STACK<=a<STACK+0x10000}
            else:
                if prior_target:save(path.with_name(f'{index:02d}-diagnostic-superseded-input.json.gz'),prior_target)
                actual=target(code,memory,call,daif,case['frequency'])
                save(path,dict(lifecycle=case['name'],function_ABI=call,frequency=case['frequency'],initial_daif=daif,
                               native_clock=False,parent_guest_replay=0,**actual))
            stage_check=path.with_name(f'{index:02d}-checks.json')
            if same_input and stage_check.exists()and load_json(stage_check)['status']=='PASS_TIMER_CALL':
                model=load_json(path.with_name(f'{index:02d}-reference.json'))
                model_memory=dict(memory)
            else:
                model=reference(lib,model_memory,call,daif,case['frequency'])
                save(path.with_name(f'{index:02d}-reference.json'),model)
            assert memory==model_memory,(case['name'],index,'nonstack RAM',[(hex(a),initial.get(a),memory.get(a),model_memory.get(a))for a in set(memory)|set(model_memory)if memory.get(a)!=model_memory.get(a)][:12])
            assert flatten(actual['writes'])==flatten(model['writes']),(case['name'],index,'ordered writes')
            for name in ('status','stop','missing','missing_size','daif','counter_reads','frequency_reads'):
                assert actual[name]==model[name],(case['name'],index,name,actual[name],model[name])
            if actual['status']==0:assert actual['value']==model['value'],(case['name'],index,'X0',actual['value'],model['value'])
            save(stage_check,dict(status='PASS_TIMER_CALL',target=path.name,entry=hex(call['entry'])))
            daif=actual['daif'];total+=len(actual['trace'])
            rows.append(dict(case=case['name'],call=index,entry=hex(call['entry']),command=call.get('x1'),
                             instructions=len(actual['trace']),status=actual['status'],stop=hex(actual['stop']),
                             value=hex(actual['value'])if actual['status']==0 else None,
                             nonstack_write_bytes=len(flatten(actual['writes'])),target=str(path.relative_to(args.output))))
    check=dict(status='PASS_TIMER_FUNCTION_LIFECYCLES',cases=len(cases()),new_function_calls=len(rows),
               new_original_instructions=total,parent_guest_replayed=0,main_runtime_guest_invocations=0,
               native_counter_frequency_known=False,source='original target words with exact SwitchState sysreg semantics',
               C_comparison='all nonstack RAM, ordered byte writes, X0 return, strict PC/missing input, DAIF, hardware read consumption',rows=rows)
    save(checks,check);print(json.dumps({k:v for k,v in check.items()if k!='rows'},indent=2))

if __name__=='__main__':main()
