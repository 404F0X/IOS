"""New finite ASC v6 register inputs: native map/raw A64/readable C."""
import argparse,ctypes as C,json
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn import arm64_const as A
import send as s
import asc_v6 as v
from asc_v6_target import B,WRITE128,LOCK,UNLOCK,WORKLOOP,DEFAULT_KERNEL,build

OBJECT,REGISTERS,PACKET=0x410000,0x500000,0x420000
RETURN,SP=0x7FFF8400,0x727F00
STACK,SIZE=0x720000,0x8000
LAB_KEYS={'IB':(0xA4376E91D50BC82F,0x5D09C7B3E1268AF4)}
CASES=[dict(name='inbox-write-pair',entry=WRITE128,arg1=PACKET,
            inputs=[(0x8800,8,0xCCCCCCCCCCCCCCCC),(0x8808,8,0xCCCCCCCCCCCCCCCC)]),
       dict(name='mailbox-lock-interrupt-input',entry=LOCK,arg1=0,inputs=[]),
       dict(name='mailbox-unlock-lock-input',entry=UNLOCK,arg1=0,inputs=[]),
       dict(name='workloop-object-input',entry=WORKLOOP,arg1=0,inputs=[])]

def put(state,address,width,value):
    state.memory.update((address+n,byte)for n,byte in enumerate(value.to_bytes(width,'little')))

def fixture(case,abi,source):
    state=v.State(source=source)
    state.memory.update((STACK+n,0xCC)for n in range(SIZE))
    put(state,OBJECT+0x100,8,REGISTERS)
    put(state,OBJECT+0xd0,8,0x440000);put(state,OBJECT+0xd8,4,1)
    put(state,OBJECT+0xf0,8,0x430000)
    put(state,PACKET,8,0xBAD0C0FFEE123456);put(state,PACKET+8,8,0x1020304050607080)
    for offset,width,value in case['inputs']:put(state,REGISTERS+offset,width,value)
    frame=abi.Frame();frame.x[:]=[0xABCD000000000000+n for n in range(31)]
    frame.x[0]=OBJECT;frame.x[1]=case['arg1'];frame.x[30]=RETURN
    C.memset(C.addressof(frame.q),0xBC,C.sizeof(frame.q))
    frame.pc=case['entry'];frame.sp=SP;frame.nzcv=9
    return state,frame

def ordered(state,persistent=False):
    return[(r['op'],r['pc'],r['address'],r['width'],r['value'])for r in state.trace
        if r['op']in('load','store')and(not persistent or not STACK<=r['address']<STACK+SIZE)]

def raw_original(case,abi,source,code,expected,state_expected):
    state,frame=fixture(case,abi,source);bus=s.Bus(state)
    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM);uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    stop=expected.pc
    pages={stop&~0xfff}|{a&~0xfff for a in code}|{a&~0xfff for a in state.memory}
    for page in pages:uc.mem_map(page,0x1000)
    for pc,data in code.items():uc.mem_write(pc,data)
    count=0
    def instruction(m,pc,width,user):
        nonlocal count
        if pc==stop:m.emu_stop();return
        count+=1
        data=code.get(pc)
        if data is not None and int.from_bytes(data,'little')==0xd503237f:
            arch=s.Architecture(state,{pc:(0xd503237f,'pacibsp')},LAB_KEYS)
            signed=arch.operation(pc,0xd503237f,m.reg_read(A.UC_ARM64_REG_X30),m.reg_read(A.UC_ARM64_REG_SP))
            m.reg_write(A.UC_ARM64_REG_X30,signed);m.reg_write(A.UC_ARM64_REG_PC,pc+4)
    def read(m,kind,a,n,value,user):
        bus.pc=m.reg_read(A.UC_ARM64_REG_PC);m.mem_write(a,bus.read(a,n))
    def write(m,kind,a,n,value,user):
        bus.pc=m.reg_read(A.UC_ARM64_REG_PC);bus.write(a,(value&((1<<(n*8))-1)).to_bytes(n,'little'))
    uc.hook_add(UC_HOOK_CODE,instruction);uc.hook_add(UC_HOOK_MEM_READ,read);uc.hook_add(UC_HOOK_MEM_WRITE,write)
    regs=list(range(A.UC_ARM64_REG_X0,A.UC_ARM64_REG_X0+29))+[A.UC_ARM64_REG_X29,A.UC_ARM64_REG_X30]
    for r,value in zip(regs,frame.x):uc.reg_write(r,value)
    uc.reg_write(A.UC_ARM64_REG_SP,SP);uc.reg_write(A.UC_ARM64_REG_PSTATE,frame.nzcv<<28|4)
    for n in range(32):uc.reg_write(A.UC_ARM64_REG_Q0+n,int.from_bytes(bytes(frame.q[n]),'little'))
    uc.emu_start(frame.pc,stop+4,count=1000)
    assert[uc.reg_read(r)for r in regs]==list(expected.x),'full GPR'
    assert uc.reg_read(A.UC_ARM64_REG_PC)==expected.pc
    assert uc.reg_read(A.UC_ARM64_REG_SP)==expected.sp
    assert uc.reg_read(A.UC_ARM64_REG_PSTATE)>>28&15==expected.nzcv
    assert b''.join(uc.reg_read(A.UC_ARM64_REG_Q0+n).to_bytes(16,'little')for n in range(32))==bytes(expected.q)
    assert state.memory==state_expected.memory,'full RAM'
    assert ordered(state)==ordered(state_expected),('ordered read/write beats',ordered(state),ordered(state_expected))
    return count

def check(q,kernel=DEFAULT_KERNEL):
    artifacts=Path(__file__).resolve().parents[3]/'recovered-artifacts';out=q/'sep-asc-v6'
    assert not(out/'checks.json').exists(),'new checks already retained'
    source=build(kernel,artifacts,out);abi=s.load_abi(artifacts)
    code={int(w[0],16):bytes.fromhex(w[1])for f in source['functions']for w in f['words']}
    sites={int(w[0],16):(int.from_bytes(bytes.fromhex(w[1]),'little'),w[2])
        for f in source['functions']for w in f['words']if w[2]in('pacibsp','retab','autibsp','autda','blraa','braa')}
    rows=[]
    for case in CASES:
        state,frame=fixture(case,abi,source);initial=s.snapshot(frame)
        bus=s.Bus(state);arch=s.Architecture(state,sites,LAB_KEYS);engine=abi.Native(bus,arch,frame,out/'map/map.so')
        engine.run(RETURN)
        if not frame.error and frame.pc==RETURN:need=None
        elif frame.error==1:need=bus.required
        elif frame.error==2:
            pc=frame.x[30]-4;role,argc=v.CALLS[pc]
            need=dict(kind='service',pc=pc,target=frame.pc,args=list(frame.x[:argc]),role=role)
        else:raise AssertionError(s.snapshot(frame))
        count=raw_original(case,abi,source,code,frame,state)
        reference,_=fixture(case,abi,source)
        result=v.readable(reference,case['entry'],OBJECT,case['arg1'],out/'asc_v6.so')
        assert result['required']==need,(case['name'],result,need)
        if need is None:assert result['status']==1 and result['x0']==frame.x[0]
        else:assert result['status']==0
        assert {a:x for a,x in reference.memory.items()if not STACK<=a<STACK+SIZE}=={a:x for a,x in state.memory.items()if not STACK<=a<STACK+SIZE},'C persistent RAM'
        assert ordered(reference,True)==ordered(state,True),'C ordered IO'
        row=dict(name=case['name'],entry=hex(case['entry']),original_instructions=count,
            returned_x0=hex(frame.x[0])if need is None else None,required=need,
            original_full_Frame_RAM_order_equal=True,readable_C_persistent_RAM_order_equal=True,
            mmio_beats=[r for r in state.trace if r['op']in('load','store')and REGISTERS<=r['address']<REGISTERS+0x88000])
        s.save(out/(case['name']+'.json.gz'),frame,state,dict(initial_frame=initial,explicit_component_input=case,
            required=need,LAB='finite mapped-object/register values; no live hardware or provider construction',
            software_LAB_keys={k:list(map(hex,value))for k,value in LAB_KEYS.items()},source='source.json'))
        rows.append(row)
    report=dict(status='PASS',target=str(kernel),bound_words=source['word_count'],paths=rows,
        new_original_instructions=sum(r['original_instructions']for r in rows),
        base_member='object+0x100 holds mapped virtual register base; explicit leaf ABI input',
        real_register_values_supplied=False,live_hardware_access=False,
        commit_scope='STP low64 then high64; hardware enqueue/dequeue effects are not encoded by these CPU leaves',
        old_cases_reexecuted=False)
    (out/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,indent=2))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--q',type=Path,required=True)
    p.add_argument('--kernel',type=Path,default=DEFAULT_KERNEL);check(**vars(p.parse_args()))
