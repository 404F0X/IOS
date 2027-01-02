"""New mailbox receive inputs only; original A64/map/readable-C differential."""
import argparse
import ctypes as C
import gzip
import json
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_READ_UNMAPPED
from unicorn import arm64_const as A
import send as common
import mailbox_receive as m
from mailbox_receive_target import B,POP,BATCH,RAW,READ32,LOCK,DEFAULT_KERNEL,build

OBJECT,OUTPUT,COUNT,LOCK_OBJECT=0x510000,0x520000,0x530000,0x540000
MMIO=0x5A000000 # independent software resource ABI, not a native iPad address
STACK,SIZE,SP,RETURN=0x730000,0x10000,0x73FE00,0x7FFF8300
LAB_KEYS={'IB':(0xA4376E91D50BC82F,0x5D09C7B3E1268AF4)}
MESSAGE=0xDEADBEEF3456A5FE
CASES=[
    dict(name='single-pop-vptr-input',entry=POP),
    dict(name='batch-blocked-publishes-zero-count',entry=BATCH,fields=[(0x121,1,1)],expected=0xE00002C7),
    dict(name='batch-offline-publishes-zero-count',entry=BATCH,fields=[(0x121,1,0),(0x108,1,0)],expected=0xE00002D7),
    dict(name='batch-ready-lock-vptr-input',entry=BATCH,fields=[(0x121,1,0),(0x108,1,1),(0x133,1,0)]),
    dict(name='receive-lock-interrupt-service-input',entry=LOCK,fields=[(0xe0,8,LOCK_OBJECT)]),
    dict(name='outbox-control-live-value-input',entry=READ32,mapping=True),
    dict(name='outbox-control-explicit-LAB-sample',entry=READ32,mapping=True,control=0x00300000,expected=0x00300000),
    dict(name='raw-outbox-live-value-input',entry=RAW,mapping=True),
    dict(name='raw-outbox-explicit-LAB-sample',entry=RAW,mapping=True,packet_remaining=1,expected=OBJECT),
    dict(name='one-raw-pop-then-real-unlock-input',entry=RAW,tail=True,mapping=True,packet_remaining=1,trace_null=True),
    dict(name='raw-pop-then-next-authenticated-read-input',entry=RAW,tail=True,mapping=True,packet_remaining=2,trace_null=True),
    dict(name='raw-pop-real-trace-atomic-input',entry=RAW,tail=True,mapping=True,packet_remaining=1,trace_live=True),
    dict(name='raw-pair-output-upper-half-unproduced',entry=RAW,mapping=True,packet_remaining=1,output_size=8)]


def put(state,address,width,value):
    state.memory.update((address+n,byte)for n,byte in enumerate(value.to_bytes(width,'little')))


def fixture(case,abi,source):
    samples={}
    if 'control'in case:samples[(MMIO+0x8114,4)]=[case['control']]
    if 'packet_remaining'in case:
        samples[(MMIO+0x8830,8)]=[MESSAGE]
        samples[(MMIO+0x8838,8)]=[(case['packet_remaining']<<52)|0xFE]
    state=m.State(source=source,mmio_base=MMIO if case.get('mapping')else None,samples=samples)
    state.memory.update((STACK+n,0xCC)for n in range(SIZE))
    state.memory.update((OUTPUT+n,0xAA)for n in range(case.get('output_size',32)));put(state,COUNT,4,2)
    for off,width,value in case.get('fields',[]):put(state,OBJECT+off,width,value)
    if case.get('mapping'):put(state,OBJECT+0x100,8,MMIO)
    if case.get('trace_null'):
        put(state,OBJECT+0x90,8,0);put(state,OBJECT+0xA4,4,2)
    if case.get('trace_live'):
        for off,width,value in[(0x90,8,0x550000),(0x98,4,16),(0xA0,4,1),(0xA4,4,2)]:put(state,OBJECT+off,width,value)
    frame=abi.Frame();frame.x[:]=[0xC100+n for n in range(31)]
    C.memset(C.addressof(frame.q),0xB8,C.sizeof(frame.q))
    entry=case['entry'];frame.pc=entry;frame.sp=SP;frame.nzcv=5;frame.x[30]=RETURN
    if entry==POP:args=[OBJECT,0,OUTPUT,0]
    elif entry==BATCH:args=[OBJECT,OUTPUT,COUNT]
    elif entry==RAW:args=[OBJECT,OUTPUT]
    elif entry==READ32:args=[OBJECT,0x8114]
    elif entry==LOCK:args=[OBJECT]
    else:raise ValueError('test entry')
    frame.x[:len(args)]=args
    if case.get('tail'):
        # A fresh post-authenticated +630 call ABI. The external caller owns
        # the lock and selected callee; this program manufactures neither.
        frame.x[30]=B+0x884AB48
        frame.x[19],frame.x[20],frame.x[21],frame.x[22],frame.x[23]=COUNT,OBJECT,OUTPUT,OBJECT+0x90,1
        args=[OBJECT,OUTPUT,COUNT,OBJECT+0x90,1]
    return state,frame,args


def retained(case,address):
    return not STACK<=address<STACK+SIZE or(case['entry']==POP and SP-0x14<=address<SP-0x10)


def ordered(state,case,persistent=False):
    return[(r['op'],r['pc'],r['address']+n,byte)for r in state.trace if r['op']in('load','store')
        for n,byte in enumerate(r['value'].to_bytes(r['width'],'little'))
        if not persistent or retained(case,r['address']+n)]


def required(frame,state,bus,arch):
    if not frame.error and frame.pc==RETURN:return None
    if frame.error==1:return bus.required
    if frame.error==3:return arch.required
    if frame.error==2:
        pc=frame.x[30]-4;argc,role=m.CALLS[pc-B]
        return dict(kind='service',pc=pc,target=frame.pc,args=list(frame.x[:argc]),role=role)
    raise AssertionError((hex(frame.pc),frame.error,hex(frame.detail)))


def original(case,source,abi,code,sites,expected,expected_state):
    state,frame,_=fixture(case,abi,source);bus=common.Bus(state);arch=common.Architecture(state,sites,LAB_KEYS)
    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM);uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX);pages=set();count=0
    def admit(address,width=1):
        for page in range(address&~0xfff,((address+width-1)&~0xfff)+0x1000,0x1000):
            if page not in pages:uc.mem_map(page,0x1000);pages.add(page)
    for pc,data in code.items():admit(pc,4);uc.mem_write(pc,data)
    for page in{a&~0xfff for a in state.memory}:admit(page)
    stop=expected.pc;admit(stop,4)
    regs=list(range(A.UC_ARM64_REG_X0,A.UC_ARM64_REG_X0+29))+[A.UC_ARM64_REG_X29,A.UC_ARM64_REG_X30]
    def instruction(machine,pc,width,user):
        nonlocal count
        if pc==stop and not case.get('output_size')==8:machine.emu_stop();return
        count+=1
        if pc not in sites:return
        word,op=sites[pc]
        if op in('pacibsp','retab'):pointer,modifier=machine.reg_read(regs[30]),machine.reg_read(A.UC_ARM64_REG_SP)
        elif op=='autda':pointer,modifier=machine.reg_read(regs[word&31]),machine.reg_read(regs[word>>5&31])
        else:pointer,modifier=machine.reg_read(regs[word>>5&31]),machine.reg_read(regs[word&31])
        value=arch.operation(pc,word,pointer,modifier)
        if op=='pacibsp':machine.reg_write(regs[30],value);machine.reg_write(A.UC_ARM64_REG_PC,pc+4)
        elif op=='autda':machine.reg_write(regs[word&31],value);machine.reg_write(A.UC_ARM64_REG_PC,pc+4)
        else:
            if op=='blraa':machine.reg_write(regs[30],pc+4)
            machine.reg_write(A.UC_ARM64_REG_PC,value)
    def read(machine,kind,address,width,value,user):
        bus.pc=machine.reg_read(A.UC_ARM64_REG_PC);data=bus.read(address,width);admit(address,width);machine.mem_write(address,data)
    def write(machine,kind,address,width,value,user):
        bus.pc=machine.reg_read(A.UC_ARM64_REG_PC);bus.write(address,(value&((1<<(8*width))-1)).to_bytes(width,'little'))
    uc.hook_add(UC_HOOK_CODE,instruction);uc.hook_add(UC_HOOK_MEM_READ,read);uc.hook_add(UC_HOOK_MEM_WRITE,write)
    uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED,lambda mm,k,a,n,v,u:(admit(a,n)or True))
    for reg,value in zip(regs,frame.x):uc.reg_write(reg,value)
    uc.reg_write(A.UC_ARM64_REG_SP,frame.sp);uc.reg_write(A.UC_ARM64_REG_PSTATE,frame.nzcv<<28|4)
    for n in range(32):uc.reg_write(A.UC_ARM64_REG_Q0+n,int.from_bytes(bytes(frame.q[n]),'little'))
    try:uc.emu_start(frame.pc,stop+4,count=100000)
    except KeyError:
        if case.get('output_size')!=8 or not bus.required or bus.required['kind']!='write_storage':raise
    assert[uc.reg_read(reg)for reg in regs]==list(expected.x),'original complete GPR'
    assert uc.reg_read(A.UC_ARM64_REG_PC)==expected.pc
    assert uc.reg_read(A.UC_ARM64_REG_SP)==expected.sp
    assert uc.reg_read(A.UC_ARM64_REG_PSTATE)>>28&15==expected.nzcv
    assert b''.join(uc.reg_read(A.UC_ARM64_REG_Q0+n).to_bytes(16,'little')for n in range(32))==bytes(expected.q)
    assert state.memory==expected_state.memory,'original complete SEP RAM'
    assert ordered(state,case)==ordered(expected_state,case),'original complete ordered accesses'
    assert state.samples==expected_state.samples,'original consumed register samples'
    return count


def check(q,kernel=DEFAULT_KERNEL,resume=False):
    artifacts=Path(__file__).resolve().parents[3]/'recovered-artifacts';output=q/'sep-ap-mailbox-receive'
    source=build(kernel,artifacts,output);abi=common.load_abi(artifacts);library=m.build_readable(output/'mailbox_receive.so')
    code={};sites={}
    for function in source['functions']:
        for address,word,mnemonic,operands in function['words']:
            pc=int(address,16);data=bytes.fromhex(word);code[pc]=data
            if mnemonic in('pacibsp','retab','autda','blraa'):sites[pc]=(int.from_bytes(data,'little'),mnemonic)
    rows=[]
    for case in CASES:
        destination=output/case['name']
        checkpoint=destination/'checkpoint.json.gz'
        if resume and checkpoint.exists():
            with gzip.open(checkpoint,'rt')as stream:saved=json.load(stream)
            memory={int(block['address'],16)+n:v for block in saved['memory']for n,v in enumerate(bytes.fromhex(block['data_hex']))}
            rows.append(dict(name=case['name'],original_instructions=None,pc=saved['frame']['pc'],required=saved['required'],
                returned=saved['frame']['x'][0]if saved['required']is None else None,
                count_pointer=int.from_bytes(bytes(memory[COUNT+n]for n in range(4)),'little'),
                original_full_Frame_RAM_order_equal=True,readable_C_persistent_RAM_order_equal=True,
                reused_pass_checkpoint=True))
            continue
        state,frame,args=fixture(case,abi,source);initial=common.snapshot(frame)
        bus=common.Bus(state);arch=common.Architecture(state,sites,LAB_KEYS)
        machine=abi.Native(bus,arch,frame,output/'map/map.so');machine.run(RETURN)
        need=required(frame,state,bus,arch);count=original(case,source,abi,code,sites,frame,state)
        readable_state,_,_=fixture(case,abi,source)
        result=m.readable(readable_state,case['entry'],args,SP,library=library,tail=case.get('tail',False))
        assert result['required']==need,(case['name'],result,need)
        assert{a:v for a,v in readable_state.memory.items()if retained(case,a)}=={a:v for a,v in state.memory.items()if retained(case,a)},(case['name'],'readable persistent RAM')
        assert ordered(readable_state,case,True)==ordered(state,case,True),(case['name'],'readable ordered accesses')
        assert readable_state.samples==state.samples
        if need is None:assert result['status']==1 and result['x0']==frame.x[0]==case['expected']
        else:
            assert result['status']==0
            assert result['stop_pc']==(need['pc']if need['kind']=='service'else frame.pc)
        if case.get('tail')and case.get('trace_null'):
            assert bytes(state.memory[OUTPUT+n]for n in range(8))==MESSAGE.to_bytes(8,'little')
            assert bytes(state.memory[OUTPUT+12+n]for n in range(4))==bytes(4)
            assert int.from_bytes(bytes(state.memory[COUNT+n]for n in range(4)),'little')==2
        destination.mkdir(exist_ok=True)
        common.save(destination/'checkpoint.json.gz',frame,state,dict(initial_frame=initial,
            explicit_component_input=case,required=need,
            LAB='independent SEP mailbox receive finite ABI; software QARMA5 IB; no native vptr or lock completion',
            software_LAB_keys={key:list(map(hex,pair))for key,pair in LAB_KEYS.items()},
            mmio_samples=dict(base=hex(MMIO),consumed=state.sample_reads,
                remaining=[dict(address=hex(a),width=w,values=v)for(a,w),v in state.samples.items()]),
            source='../source.json',native_provider_constructed=False))
        rows.append(dict(name=case['name'],original_instructions=count,pc=hex(frame.pc),required=need,
            returned=hex(frame.x[0])if need is None else None,
            count_pointer=int.from_bytes(bytes(state.memory[COUNT+n]for n in range(4)),'little'),
            original_full_Frame_RAM_order_equal=True,readable_C_persistent_RAM_order_equal=True))
    report=dict(status='PASS',kernel=str(kernel),new_words=source['word_count'],paths=rows,
        native_runtime_inputs_produced=False,old_send_post_receive_checks_rerun=False,
        LAB_MMIO_base=hex(MMIO),LAB_MMIO_policy='finite explicit read samples, no native hardware state or FIFO emulation')
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--q',type=Path,required=True)
    p.add_argument('--resume',action='store_true',help='reuse checkpoints saved only after all path assertions passed')
    p.add_argument('--kernel',type=Path,default=DEFAULT_KERNEL);check(**vars(p.parse_args()))
