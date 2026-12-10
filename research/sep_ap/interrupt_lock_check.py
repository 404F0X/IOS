"""One new ASC lock/unlock lifecycle plus strict dependency forks."""
import argparse,copy,ctypes as C,json
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn import arm64_const as A
import send as s
import interrupt_lock as m
from interrupt_lock_target import B,INTERRUPTS,SPIN,UNSPIN,DEFAULT_KERNEL,build

OBJECT,LOCK,THREAD,OTHER=0x410000,0x440000,0x610000,0x620000
STACK,STACK_SIZE,SP,RETURN=0x720000,0x8000,0x727F00,0x7FFF8500
ASC_LOCK,ASC_UNLOCK=B+0x884B3E4,B+0x884B428

def put(state,a,n,v):state.memory.update((a+j,b)for j,b in enumerate(v.to_bytes(n,'little')))
def fixture(abi,source,*,daif=0x200,preemption=1,owner=0):
    state=m.State(source=source,architecture=dict(daif=daif,tpidr_el1=THREAD))
    state.memory.update((STACK+j,0xCC)for j in range(STACK_SIZE))
    put(state,OBJECT+0xd0,8,LOCK);put(state,OBJECT+0xd8,4,0xCCCCCCCC)
    put(state,THREAD+0x1a8,4,preemption);put(state,LOCK,8,owner)
    frame=abi.Frame();frame.x[:]=[0xABCD000000000000+j for j in range(31)]
    frame.x[0]=OBJECT;frame.x[30]=RETURN;frame.pc=ASC_LOCK;frame.sp=SP;frame.nzcv=9
    C.memset(C.addressof(frame.q),0xBC,C.sizeof(frame.q));return state,frame

def ordered(state,start=0,persistent=False):
    return[r for r in state.trace[start:]if r['op']in('load','store','compare_exchange_acquire')
        and(not persistent or not STACK<=r['address']<STACK+STACK_SIZE)]

def original(abi,initial,code,sites,expected,expected_state):
    state,frame=initial;bus=m.Bus(state);arch=m.Architecture(state,sites,m.LAB_KEYS)
    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM);uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    stop=expected.pc;pages={stop&~0xfff}|{a&~0xfff for a in code}|{a&~0xfff for a in state.memory}
    for page in pages:uc.mem_map(page,0x1000)
    for pc,data in code.items():uc.mem_write(pc,data)
    regs=list(range(A.UC_ARM64_REG_X0,A.UC_ARM64_REG_X0+29))+[A.UC_ARM64_REG_X29,A.UC_ARM64_REG_X30]
    count=0
    def instruction(u,pc,width,user):
        nonlocal count
        if pc==stop:u.emu_stop();return
        count+=1;bus.pc=pc
        if pc not in sites:return
        word,op=sites[pc]
        if op=='casa':
            address=u.reg_read(regs[0]);expected_value=u.reg_read(regs[8]);desired=u.reg_read(regs[1])
            bus.atomic_begin();observed=int.from_bytes(bus.read(address,8),'little')
            if observed==expected_value:bus.write(address,desired.to_bytes(8,'little'))
            bus.emit(['event',pc,4,8,address,expected_value,desired,observed])
            u.reg_write(regs[8],observed);u.reg_write(A.UC_ARM64_REG_PC,pc+4);return
        value=arch.operation(pc,word,u.reg_read(regs[30])if op in('pacibsp','autibsp','retab')else 0,
                             u.reg_read(A.UC_ARM64_REG_SP)if op in('pacibsp','autibsp','retab')else 0)
        if op in('pacibsp','autibsp'):u.reg_write(regs[30],value)
        elif op=='retab':u.reg_write(A.UC_ARM64_REG_PC,value);return
        elif op=='mrs':u.reg_write(regs[word&31],value)
        u.reg_write(A.UC_ARM64_REG_PC,pc+4)
    def read(u,kind,a,n,value,user):
        bus.pc=u.reg_read(A.UC_ARM64_REG_PC);u.mem_write(a,bus.read(a,n))
    def write(u,kind,a,n,value,user):
        bus.pc=u.reg_read(A.UC_ARM64_REG_PC);bus.write(a,(value&((1<<(n*8))-1)).to_bytes(n,'little'))
    uc.hook_add(UC_HOOK_CODE,instruction);uc.hook_add(UC_HOOK_MEM_READ,read);uc.hook_add(UC_HOOK_MEM_WRITE,write)
    for reg,value in zip(regs,frame.x):uc.reg_write(reg,value)
    uc.reg_write(A.UC_ARM64_REG_SP,frame.sp);uc.reg_write(A.UC_ARM64_REG_PSTATE,frame.nzcv<<28|4)
    for j in range(32):uc.reg_write(A.UC_ARM64_REG_Q0+j,int.from_bytes(bytes(frame.q[j]),'little'))
    uc.emu_start(frame.pc,stop+4,count=10000)
    assert[uc.reg_read(r)for r in regs]==list(expected.x),('GPR',[(j,hex(uc.reg_read(r)),hex(expected.x[j]))for j,r in enumerate(regs)if uc.reg_read(r)!=expected.x[j]])
    assert uc.reg_read(A.UC_ARM64_REG_PC)==expected.pc
    assert uc.reg_read(A.UC_ARM64_REG_SP)==expected.sp
    assert uc.reg_read(A.UC_ARM64_REG_PSTATE)>>28&15==expected.nzcv
    assert b''.join(uc.reg_read(A.UC_ARM64_REG_Q0+j).to_bytes(16,'little')for j in range(32))==bytes(expected.q)
    assert state.memory==expected_state.memory,'full RAM'
    assert state.architecture==expected_state.architecture,'DAIF/TPIDR state'
    assert state.arch_events==expected_state.arch_events,'ordered sysreg effects'
    assert ordered(state)==ordered(expected_state),('ordered memory/atomic',ordered(state),ordered(expected_state))
    return count

def check(q,kernel=DEFAULT_KERNEL):
    out=q/'sep-interrupt-lock';assert not(out/'checks.json').exists(),'new checks already saved'
    artifacts=Path(__file__).resolve().parents[3]/'recovered-artifacts'
    out,source=build(kernel,artifacts,q);abi=s.load_abi(artifacts)
    receipt=json.loads((out/'map/source-receipt.json').read_text())
    words=[w for fn in receipt['functions']for w in fn['words']]
    code={int(w[0],16):bytes.fromhex(w[1])for w in words}
    sites={int(w[0],16):(int.from_bytes(bytes.fromhex(w[1]),'little'),w[2])for w in words
        if w[2]in('pacibsp','retab','autibsp','mrs','msr','wfe','casa')}
    rows=[]
    def step(name,state,frame,entry,object,arg=0):
        frame.pc=entry;frame.x[0]=object if entry!=INTERRUPTS else arg;frame.x[30]=RETURN
        frame.error=frame.detail=0
        initial=(copy.deepcopy(state),abi.Frame.from_buffer_copy(bytes(frame)))
        reference=copy.deepcopy(state);trace_start=len(state.trace)
        bus=m.Bus(state);arch=m.Architecture(state,sites,m.LAB_KEYS)
        engine=abi.Native(bus,arch,frame,out/'map/map.so');engine.run(RETURN)
        if not frame.error and frame.pc==RETURN:need=None
        elif frame.error==1:need=bus.required
        elif frame.error==3:need=arch.required
        elif frame.error==2:need=dict(kind='unimplemented_target',pc=frame.pc)
        else:raise AssertionError(s.snapshot(frame))
        # Preserve native result before comparing with raw instructions.
        s.save(out/(name+'.json.gz'),frame,state,dict(initial_frame=s.snapshot(initial[1]),required=need,
            architecture=state.architecture,architecture_events=state.arch_events,source='source.json',
            LAB='explicit finite DAIF/TPIDR/thread-field/lock ABI; no native thread allocation or IRQ delivery',
            software_LAB_keys={k:list(map(hex,v))for k,v in m.LAB_KEYS.items()}))
        count=original(abi,initial,code,sites,frame,state)
        result=m.readable(reference,entry,object,arg,out/'interrupt_lock.so')
        assert result['required']==need,(name,result,need)
        if need is None:assert result['status']==1
        else:assert result['status']==0
        assert reference.architecture==state.architecture,'C DAIF/TPIDR'
        assert reference.arch_events==state.arch_events,'C ordered sysreg effects'
        assert {a:v for a,v in reference.memory.items()if not STACK<=a<STACK+STACK_SIZE}=={a:v for a,v in state.memory.items()if not STACK<=a<STACK+STACK_SIZE},'C persistent RAM'
        assert ordered(reference,trace_start,True)==ordered(state,trace_start,True),'C ordered memory/atomic effects'
        row=dict(name=name,entry=hex(entry),endpoint=hex(frame.pc),error=frame.error,required=need,
            original_instructions=count,full_Frame_RAM_ordered_IO_architecture_equal=True,
            readable_C_persistent_RAM_ordered_IO_architecture_equal=True,
            architecture=dict(state.architecture),lock=hex(int.from_bytes(bytes(state.memory[LOCK+j]for j in range(8)),'little')),
            preemption=int.from_bytes(bytes(state.memory[THREAD+0x1a8+j]for j in range(4)),'little'))
        rows.append(row)
        (out/'checks.json').write_text(json.dumps(dict(status='RUNNING',new_bound_words=source['bound_new_words'],paths=rows),indent=2)+'\n')
        return row
    state,frame=fixture(abi,source)
    first=step('same-context-ASC-lock',state,frame,ASC_LOCK,OBJECT)
    assert first['required']is None and first['lock']==hex(THREAD)and first['preemption']==2 and state.architecture['daif']==0x3c0
    second=step('same-context-ASC-unlock',state,frame,ASC_UNLOCK,OBJECT)
    assert second['required']is None and second['lock']=='0x0'and second['preemption']==1 and state.architecture['daif']==0x200
    state,frame=fixture(abi,source,daif=0x280,preemption=0)
    step('enable-interrupts-needs-CPUData',state,frame,INTERRUPTS,0,1)
    state,frame=fixture(abi,source,daif=0x3c0,owner=OTHER)
    step('contended-spin-needs-event',state,frame,SPIN,LOCK)
    # Original caller may omit architectural state. Preserve its strict read
    # boundary instead of inventing a current thread.
    state,frame=fixture(abi,source,daif=0x3c0);del state.architecture['tpidr_el1']
    step('spin-needs-explicit-TPIDR',state,frame,SPIN,LOCK)
    report=dict(status='PASS',new_bound_words=source['bound_new_words'],retained_ASC_words=52,
        new_original_instructions=sum(r['original_instructions']for r in rows),paths=rows,
        same_context_lock_unlock_completed=True,old_tests_reexecuted=False,
        IRQ_delivery_modeled=False,native_thread_constructed=False,
        next_boundaries=['815ab64 missing thread.CpuDatap','8156870 contended WFE event',
            '8156848 absent TPIDR_EL1 input'])
    (out/'checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--q',type=Path,required=True)
    p.add_argument('--kernel',type=Path,default=DEFAULT_KERNEL);check(**vars(p.parse_args()))
