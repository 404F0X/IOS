"""New receive ABIs only: target A64, executable map and readable C."""
import argparse
import ctypes as C
import json
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_READ_UNMAPPED
from unicorn import arm64_const as A
import receive as r
import send as common
from receive_target import build,B,ENTRY,END,LOOKUP,TABLE

MANAGER,OBJECT,VTABLE=0x410000,0x420000,0x430000
STACK,SP,DEBUG,RETURN=0x720000,0x727000,0x440000,0x7fff9200
CASES=[
    dict(name='control-f-first',endpoint=0,opcode=15,latch=0),
    dict(name='control-f-already-latched',endpoint=0,opcode=15,latch=1),
    dict(name='control-15-first',endpoint=0,opcode=21,latch=0),
    dict(name='control-15-latched-registered',endpoint=0,opcode=21,latch=1,registered=OBJECT),
    dict(name='state4-handler',endpoint=7,state=4,control=OBJECT),
    dict(name='registered-endpoint-vptr-input',endpoint=7,registered=OBJECT),
    dict(name='registered-endpoint-auth-input',endpoint=31,registered=OBJECT,vptr=VTABLE),
    dict(name='endpoint-table-missing',endpoint=1,omit_table=True),
    dict(name='unregistered-endpoint',endpoint=7,registered=0),
    dict(name='reserved-fd',endpoint=0xfd,relay=OBJECT),
    dict(name='reserved-ff-state4',endpoint=0xff,opcode=0xff,control=OBJECT),
    dict(name='reserved-ff-without-control',endpoint=0xff,opcode=0xff,control=0),
    dict(name='bad-endpoint-fe',endpoint=0xfe),
    dict(name='bad-endpoint-20',endpoint=0x20),
    dict(name='debug-trace',endpoint=7,debug=1),
    dict(name='debug-bit3-only',endpoint=7,debug=8,registered=OBJECT),
    dict(name='queue-push',endpoint=7,queue=True,index=3,read_index=1),
    dict(name='queue-wrap',endpoint=7,queue=True,index=31,read_index=1),
    dict(name='queue-full',endpoint=7,queue=True,index=31,read_index=0),
    dict(name='missing-control-latch',endpoint=0,opcode=15,omit_latch=True),
    dict(name='lookup-u32-index',endpoint=31,lookup=True,registered=OBJECT,upper=0xdeadbeef),
    dict(name='lookup-out-of-range',endpoint=32,lookup=True),
]


def message(case):return 0x1234567800005a00|(case.get('opcode',3)<<16)|case['endpoint']


def fixture(case,source,abi):
    state=r.State(source=source)
    def put(a,n,v):
        for k,byte in enumerate(v.to_bytes(n,'little')):state.memory[a+k]=byte
    for k in range(0x8000):state.memory[STACK+k]=0xcc
    put(DEBUG,4,case.get('debug',0));put(SP+0x28,8,message(case));put(SP+8,8,MANAGER+0xa58)
    put(MANAGER+0xcc,4,case.get('state',7))
    put(MANAGER+0xd8,8,case.get('control',0));put(MANAGER+0xe0,8,case.get('relay',0))
    if not case.get('omit_latch'):put(MANAGER+0x180,1,case.get('latch',0))
    if case['endpoint']<32 and not case.get('omit_table'):
        put(TABLE+case['endpoint']*8,8,case.get('registered',0))
    if 'vptr'in case:put(OBJECT,8,case['vptr'])
    if case.get('queue'):
        put(MANAGER+0xa58,8,0x450000);put(MANAGER+0xa60,4,case['index']);put(MANAGER+0xa64,4,case['read_index'])
        for k in range(32*8):state.memory[MANAGER+0xa68+k]=0xa5
    frame=abi.Frame();frame.x[:]=[0xb200+n for n in range(31)];frame.sp=SP;frame.pc=ENTRY;frame.nzcv=5
    C.memset(C.addressof(frame.q),0xd2,C.sizeof(frame.q))
    frame.x[8]=message(case);frame.x[19]=MANAGER;frame.x[22]=1;frame.x[23]=MANAGER+0x180
    frame.x[24]=B+0x74a068a;frame.x[26]=1;frame.x[28]=DEBUG;frame.x[30]=RETURN
    if case.get('queue'):frame.pc=B+0x9518188
    if case.get('lookup'):
        frame.pc=LOOKUP;frame.x[0]=case['endpoint']|(case.get('upper',0)<<32)
    return state,frame


def ordered(state,skip=()):return[(x['op'],x['pc'],x['address']+n,b)for index,x in enumerate(state.trace)if index not in skip and x['op']in('load','store')
    for n,b in enumerate(x['value'].to_bytes(x['width'],'little'))]


def required(frame,bus,arch):
    if frame.error==0 and frame.pc in(END,RETURN):return None
    if frame.error==1:return bus.required
    if frame.error==3:return arch.required
    if frame.error==2:
        pc=frame.x[30]-4;argc,role=r.CALL_SPECS[pc-B]
        return dict(kind='service',**r.call_request(bus.state,pc,frame.pc,list(frame.x[:argc]),frame.sp))
    raise AssertionError((hex(frame.pc),frame.error,hex(frame.detail)))


def original(case,source,abi,words,sites,expected,expected_state):
    state,frame=fixture(case,source,abi);bus=r.Bus(state);arch=common.Architecture(state,sites,{})
    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM);uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX);pages=set()
    def admit(a,n=1):
        for page in range(a&~0xfff,((a+n-1)&~0xfff)+0x1000,0x1000):
            if page not in pages:uc.mem_map(page,0x1000);pages.add(page)
    for pc,data in words.items():admit(pc,4);uc.mem_write(pc,data)
    for a in state.memory:admit(a)
    stop=int(expected['pc'],16);admit(stop,4);count=0;cas={};writebacks=[]
    registers=list(range(A.UC_ARM64_REG_X0,A.UC_ARM64_REG_X0+29))+[A.UC_ARM64_REG_X29,A.UC_ARM64_REG_X30]
    def instruction(machine,pc,width,user):
        nonlocal count
        if pc==stop:machine.emu_stop();return
        count+=1
        if pc==B+0x9518090:
            cas.update(expected=machine.reg_read(registers[8])&255,
                       desired=machine.reg_read(registers[22])&255,
                       address=machine.reg_read(registers[23]))
        if pc not in sites:return
        word,operation=sites[pc]
        if operation=='autda':pointer,modifier=machine.reg_read(registers[word&31]),machine.reg_read(registers[word>>5&31])
        else:pointer,modifier=machine.reg_read(registers[word>>5&31]),machine.reg_read(registers[word&31])
        value=arch.operation(pc,word,pointer,modifier)
        if operation=='autda':machine.reg_write(registers[word&31],value);machine.reg_write(A.UC_ARM64_REG_PC,pc+4)
        else:machine.reg_write(registers[30],pc+4);machine.reg_write(A.UC_ARM64_REG_PC,value)
    def read(machine,kind,address,width,value,user):
        bus.pc=machine.reg_read(A.UC_ARM64_REG_PC);data=bus.read(address,width)
        if bus.pc==B+0x9518090:
            assert(address,width)==(cas['address'],1)
            cas['observed']=int.from_bytes(data,'little')
        admit(address,width);machine.mem_write(address,data)
    def write(machine,kind,address,width,value,user):
        bus.pc=machine.reg_read(A.UC_ARM64_REG_PC)
        bus.write(address,(value&((1<<(8*width))-1)).to_bytes(width,'little'))
        if bus.pc==B+0x9518090 and cas['observed']!=cas['expected']:
            # Preserve the raw hook and classify only this failed comparison.
            # A successful CAS is always retained, even a store of the same value.
            assert(address,width,value)==(cas['address'],1,cas['observed'])
            writebacks.append(dict(pc=hex(bus.pc),trace_index=len(state.trace)-1,
                width=width,value=value,**cas,
                classification='Unicorn failed-CAS writeback of the observed old byte; native bus transaction unknown'))
    uc.hook_add(UC_HOOK_CODE,instruction);uc.hook_add(UC_HOOK_MEM_READ,read);uc.hook_add(UC_HOOK_MEM_WRITE,write)
    uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED,lambda m,k,a,n,v,u:(admit(a,n)or True))
    for reg,value in zip(registers,frame.x):uc.reg_write(reg,value)
    uc.reg_write(A.UC_ARM64_REG_SP,frame.sp);uc.reg_write(A.UC_ARM64_REG_PSTATE,frame.nzcv<<28|4)
    for n in range(32):uc.reg_write(A.UC_ARM64_REG_Q0+n,int.from_bytes(bytes(frame.q[n]),'little'))
    uc.emu_start(frame.pc,stop+4,count=100000)
    assert list(map(hex,(uc.reg_read(reg)for reg in registers)))==expected['x'],(case['name'],'GPR')
    assert hex(uc.reg_read(A.UC_ARM64_REG_SP))==expected['sp']
    assert hex(uc.reg_read(A.UC_ARM64_REG_PC))==expected['pc']
    assert uc.reg_read(A.UC_ARM64_REG_PSTATE)>>28&15==int(expected['nzcv'],16)
    assert b''.join(uc.reg_read(A.UC_ARM64_REG_Q0+n).to_bytes(16,'little')for n in range(32)).hex()==expected['q']
    assert state.memory==expected_state.memory,(case['name'],'complete RAM')
    assert ordered(state,[x['trace_index']for x in writebacks])==ordered(expected_state),(
        case['name'],'effective ordered accesses',ordered(state),ordered(expected_state))
    return count,writebacks


def check(q,kernel):
    root=Path(__file__).resolve().parents[2];artifacts=root.parent/'recovered-artifacts';output=q/'sep-ap-receive'
    source=build(kernel,artifacts,output);abi=common.load_abi(artifacts);library=r.build_readable(output/'receive.so')
    words={int(w[0],16):bytes.fromhex(w[1])for w in source['words']}
    sites={int(w[0],16):(int.from_bytes(bytes.fromhex(w[1]),'little'),w[2])for w in source['words']if w[2]in('autda','blraa')}
    rows=[]
    for case in CASES:
        state,frame=fixture(case,source,abi);bus=r.Bus(state);arch=common.Architecture(state,sites,{})
        initial=common.snapshot(frame);machine=abi.Native(bus,arch,frame,output/'map/map.so')
        machine.run(RETURN if case.get('lookup')else END);need=required(frame,bus,arch)
        count,writebacks=original(case,source,abi,words,sites,common.snapshot(frame),state)
        if not case.get('lookup'):
            other,_=fixture(case,source,abi)
            result=r.readable(other,MANAGER,SP,message(case),DEBUG,library=library,
                              queue_only=case.get('queue',False),saved_irq=1)
            assert result['required']==need,(case['name'],result['required'],need)
            assert other.memory==state.memory,(case['name'],'readable full RAM')
            assert ordered(other)==ordered(state),(case['name'],'readable ordered accesses',ordered(other),ordered(state))
            assert result['completed']==(need is None)
        else:
            assert frame.x[0]==(case.get('registered',0)if case['endpoint']<=31 else 0)
        destination=output/case['name'];destination.mkdir(exist_ok=True)
        common.save(destination/'checkpoint.json.gz',frame,state,dict(initial_frame=initial,
            explicit_component_input=case,required=need,source='../source.json',
            LAB='independent SEP AP post-pop/post-lock ABI; no native provider result or physical input supplied',
            software_LAB_keys={},crypto_body_recovered=False))
        rows.append(dict(name=case['name'],original_instructions=count,pc=hex(frame.pc),required=need,
                         complete_Frame_RAM_and_effective_ordered_accesses_equal=True,
                         oracle_failed_CAS_writebacks=writebacks,readable_C_checked=not case.get('lookup',False)))
        print(json.dumps(dict(case=case['name'],instructions=count,pc=hex(frame.pc),status='PASS')),flush=True)
    report=dict(status='PASS',target_kernel=str(kernel),target_words=source['word_count'],paths=rows,
                original_instructions=sum(x['original_instructions']for x in rows),
                atomic_contract='CAS compare-fail old-byte writeback callbacks are recorded separately at 9518090; all successful CAS stores remain in the ordered comparison',
                native_failed_CAS_bus_transactions_known=False,
                scope='post-pop dispatch / real endpoint lookup / separate post-lock queue push',
                popMailbox_and_lock_operations_supplied=False,old_send_cases_run=False)
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps({k:v for k,v in report.items()if k!='paths'}))


def check_callbacks(q):
    """Only the changed ctypes exception boundary; no original instructions."""
    root=Path(__file__).resolve().parents[2];artifacts=root.parent/'recovered-artifacts';output=q/'sep-ap-receive'
    source=json.loads((output/'source.json').read_text());abi=common.load_abi(artifacts)
    library=r.build_readable(output/'receive.so');rows=[]
    for operation in ('read','write','service'):
        case=dict(endpoint=7,queue=operation=='write',index=3,read_index=1)
        state,frame=fixture(case,source,abi);sentinel=ValueError('explicit callback failure: '+operation)
        def fail(*args):raise sentinel
        if operation=='read':state.load=fail
        elif operation=='write':state.store=fail
        else:state.external_provider=fail
        try:r.readable(state,MANAGER,SP,message(case),DEBUG,library=library,queue_only=case['queue'],saved_irq=1)
        except ValueError as exc:assert exc is sentinel
        else:raise AssertionError('callback exception was swallowed: '+operation)
        if operation=='read':assert not state.trace
        elif operation=='write':
            assert all(x['op']!='store'for x in state.trace)
            assert state.trace[-1]['pc']==B+0x95181a8
        else:assert state.trace[-1]['op']=='external_call'and state.trace[-1]['pc']==B+0x951816c
        rows.append(dict(operation=operation,status='PASS',stopped_before_next_target_operation=True))
    report=dict(status='PASS',paths=rows,original_instructions=0)
    (output/'callback-checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--q',type=Path,required=True);parser.add_argument('--kernel',type=Path)
    parser.add_argument('--callbacks-only',action='store_true')
    args=parser.parse_args()
    if args.callbacks_only:check_callbacks(args.q)
    else:
        if args.kernel is None:parser.error('--kernel is required for new original-word paths')
        check(args.q,args.kernel)
