"""Only new SEP AP inputs: original A64 versus machine map and readable C."""
import argparse
import ctypes as C
import json
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_READ_UNMAPPED
from unicorn import arm64_const as A
import send as s
from target import build,B,ENTRY

MANAGER,ENDPOINT,MESSAGE,FLAGS,PROVIDER,SCHEDULER=0x310000,0x320000,0x330000,0x340000,0x350000,0x360000
STACK,STACK_SIZE=0x710000,0x8000
SP,RETURN=STACK+STACK_SIZE-0x100,0x7FFF8100
# Public constants used solely by this independent SEP AP component LAB.
LAB_KEYS={'IB':(0xA4376E91D50BC82F,0x5D09C7B3E1268AF4)}
MESSAGE_VALUE=0xDEADBEEF3456A5AA

CASES=[
    dict(name='nonreceptive',state=4,endpoint=5),
    dict(name='reserved-endpoint-rewrite',state=2,endpoint=0xfe,debug=0),
    dict(name='flag1-embedded-endpoint',state=2,endpoint=0xfe,flags=2,debug=8),
    dict(name='prepare-state8',state=7,endpoint=0,global_flag=0,message=0xDEADBEEF0012A5AA,debug=0),
    dict(name='handshake-state9',state=7,endpoint=0,global_flag=0,message=0xDEADBEEF040CA5AA,debug=0),
    dict(name='state8-notready-return',state=8,endpoint=0,message=0xDEADBEEF0012A5AA),
    dict(name='state8-wake-service',state=8,endpoint=1),
    dict(name='active-busy-assertion',state=9,endpoint=1,global_flag=1),
    dict(name='active-ff-assertion',state=7,endpoint=0xff,global_flag=0),
    dict(name='active-range-assertion',state=7,endpoint=0x20,global_flag=0),
    dict(name='scheduler-cancel-input',state=9,endpoint=0,global_flag=0,
         message=0xDEADBEEF0012A5AA,scheduler=SCHEDULER),
    dict(name='transport-auth-input',state=2,endpoint=0xfe,debug=0,provider_vptr=0x760000),
    dict(name='debug-trace-service',state=2,endpoint=0xfe,debug=1),
    dict(name='missing-handshake-marker',state=7,endpoint=0,global_flag=0,message=0xDEADBEEF000CA5AA),
    dict(name='active-global-input',state=7,endpoint=1),
    dict(name='debug-mask-input',state=2,endpoint=0xfe),
]


def fixture(case,source,abi):
    state=s.State(source=source)
    def put(address,width,value):
        for n,byte in enumerate(value.to_bytes(width,'little')):state.memory[address+n]=byte
    for n in range(STACK_SIZE):state.memory[STACK+n]=0xCC
    # Selected incoming fields only. This is a finite method ABI, not a fully
    # constructed manager/provider or a recovered SEP boot history.
    for address,width,value in (
        (MANAGER+0x88,8,PROVIDER),(MANAGER+0xcc,4,case['state']),
        (MANAGER+0x12c,1,0),(MANAGER+0x120,8,case.get('scheduler',0)),
        (ENDPOINT,4,case['endpoint']),(MESSAGE,8,case.get('message',MESSAGE_VALUE)),
        (FLAGS,4,case.get('flags',0))):put(address,width,value)
    if 'debug'in case:put(source['debug_GOT']['fixup']['target'],4,case['debug'])
    if 'global_flag'in case:put(s.STATE_FLAG,1,case['global_flag'])
    if 'provider_vptr'in case:put(PROVIDER,8,case['provider_vptr'])
    frame=abi.Frame();frame.x[:]=[0xA100+n for n in range(31)]
    C.memset(C.addressof(frame.q),0xB6,C.sizeof(frame.q))
    frame.x[0],frame.x[1],frame.x[2],frame.x[3],frame.x[4]=MANAGER,ENDPOINT,MESSAGE,0xA103,FLAGS
    frame.x[30]=RETURN;frame.sp=SP;frame.pc=ENTRY;frame.nzcv=5
    return state,frame


def retained(address):
    # The target-created request and printf stack arguments remain observable.
    return not STACK<=address<STACK+STACK_SIZE or SP-0x90<=address<SP-0x60


def persistent(state):return {a:v for a,v in state.memory.items()if retained(a)}


def ordered(state,persist_only):
    return [(row['op'],row['pc'],row['address']+n,byte)for row in state.trace if row['op']in('load','store')
        for n,byte in enumerate(row['value'].to_bytes(row['width'],'little'))
        if not persist_only or retained(row['address']+n)]


def required(frame,state,bus,arch):
    if not frame.error and frame.pc==RETURN:return None
    if frame.error==1:return bus.required
    if frame.error==3:return arch.required
    if frame.error==2:
        pc=frame.x[30]-4
        argc,role=s.CALL_SPECS[pc-B]
        return dict(kind='service',**s.call_request(state,pc,frame.pc,list(frame.x[:argc]),frame.sp))
    raise AssertionError(('unexpected SEP stop',hex(frame.pc),frame.error,hex(frame.detail)))


def original(case,source,abi,code,sites,expected,expected_state):
    state,frame=fixture(case,source,abi);bus=s.Bus(state);arch=s.Architecture(state,sites,LAB_KEYS)
    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM);uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX);pages=set()
    def admit(address,width=1):
        for page in range(address&~0xfff,((address+width-1)&~0xfff)+0x1000,0x1000):
            if page not in pages:uc.mem_map(page,0x1000);pages.add(page)
    for pc,word in code.items():admit(pc,4);uc.mem_write(pc,word)
    for page in {a&~0xfff for a in state.memory}:admit(page)
    stop=int(expected['pc'],16);admit(stop,4);count=0
    registers=list(range(A.UC_ARM64_REG_X0,A.UC_ARM64_REG_X0+29))+[A.UC_ARM64_REG_X29,A.UC_ARM64_REG_X30]
    def instruction(machine,pc,width,user):
        nonlocal count
        if pc==stop:machine.emu_stop();return
        count+=1
        if pc not in sites:return
        word,operation=sites[pc]
        if operation in('pacibsp','retab'):
            pointer,modifier=machine.reg_read(registers[30]),machine.reg_read(A.UC_ARM64_REG_SP)
        elif operation=='autda':pointer,modifier=machine.reg_read(registers[word&31]),machine.reg_read(registers[word>>5&31])
        else:pointer,modifier=machine.reg_read(registers[word>>5&31]),machine.reg_read(registers[word&31])
        value=arch.operation(pc,word,pointer,modifier)
        if operation=='pacibsp':machine.reg_write(registers[30],value);machine.reg_write(A.UC_ARM64_REG_PC,pc+4)
        elif operation=='autda':machine.reg_write(registers[word&31],value);machine.reg_write(A.UC_ARM64_REG_PC,pc+4)
        else:
            if operation=='blraa':machine.reg_write(registers[30],pc+4)
            machine.reg_write(A.UC_ARM64_REG_PC,value)
    def read(machine,kind,address,width,value,user):
        bus.pc=machine.reg_read(A.UC_ARM64_REG_PC);data=bus.read(address,width)
        admit(address,width);machine.mem_write(address,data)
    def write(machine,kind,address,width,value,user):
        bus.pc=machine.reg_read(A.UC_ARM64_REG_PC)
        bus.write(address,(value&((1<<(8*width))-1)).to_bytes(width,'little'))
    uc.hook_add(UC_HOOK_CODE,instruction);uc.hook_add(UC_HOOK_MEM_READ,read);uc.hook_add(UC_HOOK_MEM_WRITE,write)
    uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED,lambda m,k,a,n,v,u:(admit(a,n)or True))
    for reg,value in zip(registers,frame.x):uc.reg_write(reg,value)
    uc.reg_write(A.UC_ARM64_REG_SP,frame.sp);uc.reg_write(A.UC_ARM64_REG_PSTATE,frame.nzcv<<28|4)
    for n in range(32):uc.reg_write(A.UC_ARM64_REG_Q0+n,int.from_bytes(bytes(frame.q[n]),'little'))
    uc.emu_start(frame.pc,stop+4,count=100000)
    assert list(map(hex,(uc.reg_read(reg)for reg in registers)))==expected['x'],'original complete GPR'
    assert hex(uc.reg_read(A.UC_ARM64_REG_PC))==expected['pc']
    assert hex(uc.reg_read(A.UC_ARM64_REG_SP))==expected['sp']
    assert uc.reg_read(A.UC_ARM64_REG_PSTATE)>>28&15==int(expected['nzcv'],16)
    assert b''.join(uc.reg_read(A.UC_ARM64_REG_Q0+n).to_bytes(16,'little')for n in range(32)).hex()==expected['q']
    assert state.memory==expected_state.memory,'original complete own SEP Bus RAM'
    assert ordered(state,False)==ordered(expected_state,False),'original ordered complete RAM accesses'
    return count


def check(q,kernel=None):
    root=Path(__file__).resolve().parents[2];artifacts=root.parent/'recovered-artifacts';output=q/'sep-ap-send'
    if kernel is not None:output=output/'send-explicit-kernel'
    # Keep the accepted historical suite on its original profile unless the
    # caller explicitly supplies a different kernel image.
    source=build(kernel or artifacts/'vm-vfs-upl/evidence/target/kernelcache.macho',artifacts,output)
    library=s.build_readable(output/'send.so');abi=s.load_abi(artifacts)
    code={};sites={}
    for address,word,mnemonic,operands in source['words']:
        pc=int(address,16);data=bytes.fromhex(word);code[pc]=data
        if mnemonic in('pacibsp','retab','autda','blraa'):sites[pc]=(int.from_bytes(data,'little'),mnemonic)
    rows=[]
    for case in CASES:
        state,frame=fixture(case,source,abi);initial=s.snapshot(frame);bus=s.Bus(state);arch=s.Architecture(state,sites,LAB_KEYS)
        machine=abi.Native(bus,arch,frame,output/'map/map.so');stop=machine.run(RETURN)
        need=required(frame,state,bus,arch)
        count=original(case,source,abi,code,sites,s.snapshot(frame),state)
        readable_state,_=fixture(case,source,abi)
        result=s.readable(readable_state,MANAGER,ENDPOINT,MESSAGE,FLAGS,SP,library=library)
        assert result['required']==need,(case['name'],result['required'],need)
        assert persistent(readable_state)==persistent(state),(case['name'],'readable persistent RAM')
        assert ordered(readable_state,True)==ordered(state,True),(case['name'],'readable ordered persistent accesses')
        if need is None:assert result['status']==1 and result['result']['x0']==frame.x[0]
        else:assert result['status']==0
        packet_stores=[row for row in state.trace if row['op']=='store'and row['pc']==B+0x951A360]
        assert bool(packet_stores)==bool(result['result']['request_valid'])
        packet=None
        if packet_stores:
            packet=packet_stores[0]['value'];assert packet==result['result']['request']
            expected_message=case.get('message',MESSAGE_VALUE)
            expected_low=(expected_message&255)if case.get('flags',0)&2 else case['endpoint']&255
            assert packet==(expected_message&~255)|expected_low
        assert int.from_bytes(bytes(state.memory[MESSAGE+n]for n in range(8)),'little')==case.get('message',MESSAGE_VALUE)
        manager_state=int.from_bytes(bytes(state.memory[MANAGER+0xcc+n]for n in range(4)),'little')
        if case['name']=='prepare-state8':assert manager_state==8 and state.memory[s.STATE_FLAG]==1
        if case['name']=='handshake-state9':assert manager_state==9 and state.memory[MANAGER+0x12c]==1
        destination=output/case['name'];destination.mkdir(exist_ok=True)
        s.save(destination/'checkpoint.json.gz',frame,state,dict(initial_frame=initial,explicit_component_input=case,
            required=need,LAB='independent SEP AP software QARMA5 IB profile; native keys unknown',
            software_LAB_keys={k:list(map(hex,v))for k,v in LAB_KEYS.items()},architecture_events=arch.events,
            source='../source.json',crypto_body_recovered=False))
        rows.append(dict(name=case['name'],original_instructions=count,pc=hex(frame.pc),required=need,
            manager_state=manager_state,request=None if packet is None else hex(packet),
            completed=need is None,return_x0=hex(frame.x[0])if need is None else None,
            original_full_Frame_RAM_equal=True,readable_C_persistent_RAM_and_ordered_accesses_equal=True))
    report=dict(status='PASS',target_words=220,paths=rows,crypto_body_recovered=False,
        native_hardware_inputs_produced=False,old_AVD_ANE_business_cases_run=False,
        flag_bit1='preserves embedded endpoint; otherwise new stack request low byte is caller endpoint',
        original_message_pointer_mutated=False)
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(status='PASS',target_words=220,paths=[dict(name=r['name'],instructions=r['original_instructions'],
        manager_state=r['manager_state'],request=r['request'],pc=r['pc'])for r in rows])))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--q',type=Path,required=True)
    parser.add_argument('--kernel',type=Path)
    check(**vars(parser.parse_args()))
