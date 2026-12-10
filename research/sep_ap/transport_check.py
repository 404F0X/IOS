"""Only new 21G93 transport inputs; compare A64, translated map and readable C."""
import argparse
import ctypes as C
import json
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_READ_UNMAPPED
from unicorn import arm64_const as A
import send as s
import transport as t
from transport_target import B,POST,NUB_CREATE,DEFAULT_KERNEL,build

OBJECT,PACKET,PROVIDER=0x410000,0x420000,0x430000
STACK,SIZE,SP,RETURN=0x720000,0x8000,0x727F00,0x7FFF8200
LAB_KEYS={'IB':(0xA4376E91D50BC82F,0x5D09C7B3E1268AF4)}
CASES=[
    dict(name='transport-blocked',entry=POST,fields=[(0x121,1,1)],expected=0xE00002C7),
    dict(name='transport-offline',entry=POST,fields=[(0x121,1,0),(0x108,1,0)],expected=0xE00002D7),
    dict(name='transport-suppressed',entry=POST,fields=[(0x121,1,0),(0x108,1,1),(0x158,4,6),(0x133,1,1)],expected=0xE00002D7),
    dict(name='transport-ready-vptr-input',entry=POST,fields=[(0x121,1,0),(0x108,1,1),(0x158,4,6),(0x133,1,0)]),
    dict(name='nub-create-allocation-input',entry=NUB_CREATE,fields=[])]


def fixture(case,abi,source):
    state=t.State(source=source)
    state.memory.update((STACK+n,0xCC)for n in range(SIZE))
    for offset,width,value in case['fields']:
        state.memory.update((OBJECT+offset+n,byte)for n,byte in enumerate(value.to_bytes(width,'little')))
    frame=abi.Frame();frame.x[:]=[0xB100+n for n in range(31)]
    C.memset(C.addressof(frame.q),0xB7,C.sizeof(frame.q))
    frame.x[0],frame.x[1],frame.x[2],frame.x[3],frame.x[4]=OBJECT,PROVIDER,PACKET,0,1
    frame.x[30]=RETURN;frame.sp=SP;frame.pc=case['entry'];frame.nzcv=5
    return state,frame


def ordered(state,persistent=False):
    return[(row['op'],row['pc'],row['address']+n,byte)for row in state.trace if row['op']in('load','store')
           for n,byte in enumerate(row['value'].to_bytes(row['width'],'little'))
           if not persistent or not STACK<=row['address']+n<STACK+SIZE]


def required(frame,bus,arch):
    if not frame.error and frame.pc==RETURN:return None
    if frame.error==1:return bus.required
    if frame.error==3:return arch.required
    if frame.error==2:
        pc=frame.x[30]-4;argc,role=t.CALLS[pc-B]
        return dict(kind='service',pc=pc,target=frame.pc,args=list(frame.x[:argc]),role=role)
    raise AssertionError((hex(frame.pc),frame.error,hex(frame.detail)))


def original(case,source,abi,code,sites,expected,state_expected):
    state,frame=fixture(case,abi,source);bus=s.Bus(state);arch=s.Architecture(state,sites,LAB_KEYS)
    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM);uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX);pages=set();count=0
    def admit(address,width=1):
        for page in range(address&~0xfff,((address+width-1)&~0xfff)+0x1000,0x1000):
            if page not in pages:uc.mem_map(page,0x1000);pages.add(page)
    for pc,data in code.items():admit(pc,4);uc.mem_write(pc,data)
    for page in{a&~0xfff for a in state.memory}:admit(page)
    stop=expected.pc;admit(stop,4)
    regs=list(range(A.UC_ARM64_REG_X0,A.UC_ARM64_REG_X0+29))+[A.UC_ARM64_REG_X29,A.UC_ARM64_REG_X30]
    def instruction(m,pc,width,user):
        nonlocal count
        if pc==stop:m.emu_stop();return
        count+=1
        if pc not in sites:return
        word,op=sites[pc]
        if op in('pacibsp','retab'):pointer,modifier=m.reg_read(regs[30]),m.reg_read(A.UC_ARM64_REG_SP)
        elif op=='autda':pointer,modifier=m.reg_read(regs[word&31]),m.reg_read(regs[word>>5&31])
        else:pointer,modifier=m.reg_read(regs[word>>5&31]),m.reg_read(regs[word&31])
        value=arch.operation(pc,word,pointer,modifier)
        if op=='pacibsp':m.reg_write(regs[30],value);m.reg_write(A.UC_ARM64_REG_PC,pc+4)
        elif op=='autda':m.reg_write(regs[word&31],value);m.reg_write(A.UC_ARM64_REG_PC,pc+4)
        else:
            if op=='blraa':m.reg_write(regs[30],pc+4)
            m.reg_write(A.UC_ARM64_REG_PC,value)
    def read(m,kind,address,width,value,user):
        bus.pc=m.reg_read(A.UC_ARM64_REG_PC);data=bus.read(address,width);admit(address,width);m.mem_write(address,data)
    def write(m,kind,address,width,value,user):
        bus.pc=m.reg_read(A.UC_ARM64_REG_PC);bus.write(address,(value&((1<<(8*width))-1)).to_bytes(width,'little'))
    uc.hook_add(UC_HOOK_CODE,instruction);uc.hook_add(UC_HOOK_MEM_READ,read);uc.hook_add(UC_HOOK_MEM_WRITE,write)
    uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED,lambda m,k,a,n,v,u:(admit(a,n)or True))
    for reg,value in zip(regs,frame.x):uc.reg_write(reg,value)
    uc.reg_write(A.UC_ARM64_REG_SP,frame.sp);uc.reg_write(A.UC_ARM64_REG_PSTATE,frame.nzcv<<28|4)
    for n in range(32):uc.reg_write(A.UC_ARM64_REG_Q0+n,int.from_bytes(bytes(frame.q[n]),'little'))
    uc.emu_start(frame.pc,stop+4,count=100000)
    assert[m for m in map(uc.reg_read,regs)]==list(expected.x),'complete GPR'
    assert uc.reg_read(A.UC_ARM64_REG_PC)==expected.pc
    assert uc.reg_read(A.UC_ARM64_REG_SP)==expected.sp
    assert uc.reg_read(A.UC_ARM64_REG_PSTATE)>>28&15==expected.nzcv
    assert b''.join(uc.reg_read(A.UC_ARM64_REG_Q0+n).to_bytes(16,'little')for n in range(32))==bytes(expected.q)
    assert state.memory==state_expected.memory,'complete SEP RAM'
    assert ordered(state)==ordered(state_expected),'complete ordered accesses'
    return count


def check(q,kernel=DEFAULT_KERNEL):
    artifacts=Path(__file__).resolve().parents[3]/'recovered-artifacts';output=q/'sep-ap-send/transport-21G93'
    source=build(kernel,artifacts,output);abi=s.load_abi(artifacts);library=t.build_readable(output/'transport.so')
    code={};sites={}
    for fn in source['functions']:
        for address,word,mnemonic,operands in fn['words']:
            pc=int(address,16);data=bytes.fromhex(word);code[pc]=data
            if mnemonic in('pacibsp','retab','autda','blraa'):sites[pc]=(int.from_bytes(data,'little'),mnemonic)
    rows=[]
    for case in CASES:
        case=dict(case,object=OBJECT,message=PACKET,provider=PROVIDER,wait=1)
        state,frame=fixture(case,abi,source);initial=s.snapshot(frame);bus=s.Bus(state);arch=s.Architecture(state,sites,LAB_KEYS)
        machine=abi.Native(bus,arch,frame,output/'map/map.so');machine.run(RETURN)
        need=required(frame,bus,arch);count=original(case,source,abi,code,sites,frame,state)
        readable_state,_=fixture(case,abi,source);result=t.readable(readable_state,case,library)
        assert result['required']==need,(case['name'],result,need)
        assert{a:v for a,v in readable_state.memory.items()if not STACK<=a<STACK+SIZE}=={a:v for a,v in state.memory.items()if not STACK<=a<STACK+SIZE}
        assert ordered(readable_state,True)==ordered(state,True)
        if need is None:assert result['status']==1 and result['x0']==frame.x[0]==case['expected']
        else:
            assert result['status']==0
            assert result['stop_pc']==(need['pc']if need['kind']=='service'else frame.pc)
        destination=output/case['name'];destination.mkdir(exist_ok=True)
        s.save(destination/'checkpoint.json.gz',frame,state,dict(initial_frame=initial,explicit_component_input=case,
            required=need,LAB='independent SEP AP software QARMA5 IB profile; method-entry finite ABI, no native provider object',
            software_LAB_keys={k:list(map(hex,v))for k,v in LAB_KEYS.items()},architecture_events=arch.events,
            source='../source.json',native_provider_constructed=False))
        rows.append(dict(name=case['name'],original_instructions=count,pc=hex(frame.pc),required=need,
                         returned=None if need else hex(frame.x[0]),original_full_Frame_RAM_order_equal=True,
                         readable_C_nonstack_RAM_order_equal=True))
    report=dict(status='PASS',kernel=str(kernel),new_words=source['word_count'],paths=rows,
        readable_scope='full postMailbox controller; exercised only entry guards and first missing-vptr boundary; remaining external operations strict',
        original_send_suite_rerun=False,native_provider_constructed=False)
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--q',type=Path,required=True)
    p.add_argument('--kernel',type=Path,default=DEFAULT_KERNEL);check(**vars(p.parse_args()))
