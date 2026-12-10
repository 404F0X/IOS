"""New raw-storage ASC construction and separate genuine metaclass lifecycle."""
import argparse,copy,ctypes as C,json
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn import arm64_const as A
import send as s
import constructor as m
from constructor_target import B,CTOR,ALLOC,POST_ALLOC,STATIC,META,DEFAULT_KERNEL,build

OBJECT,SIZE,STACK,STACK_SIZE,SP,RETURN=0x450000,0x1a8,0x740000,0x8000,0x747f00,0x7fff8600

def fixture(abi,source,static=False):
    state=s.State(source=source);state.memory.update((STACK+j,0xcc)for j in range(STACK_SIZE))
    if static:state.memory.update((META+j,0)for j in range(0x28))
    else:state.memory.update((OBJECT+j,0xcc)for j in range(SIZE))
    frame=abi.Frame();frame.x[:]=[0xabcd000000000000+j for j in range(31)]
    frame.pc=STATIC if static else CTOR;frame.x[0]=META if static else OBJECT
    frame.x[30]=RETURN;frame.sp=SP;frame.nzcv=9
    C.memset(C.addressof(frame.q),0xbc,C.sizeof(frame.q));return state,frame

def ordered(state,persistent=False):
    return[r for r in state.trace if r['op']in('load','store')and
        (not persistent or not STACK<=r['address']<STACK+STACK_SIZE)]

def original(initial,sites,code,expected,expected_state):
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
        count+=1
        if pc not in sites:return
        word,op=sites[pc]
        if op=='pacda':pointer,modifier=u.reg_read(regs[word&31]),u.reg_read(regs[word>>5&31])
        else:pointer,modifier=u.reg_read(regs[30]),u.reg_read(A.UC_ARM64_REG_SP)
        value=arch.operation(pc,word,pointer,modifier)
        if op=='pacda':u.reg_write(regs[word&31],value)
        elif op=='pacibsp':u.reg_write(regs[30],value)
        else:u.reg_write(A.UC_ARM64_REG_PC,value);return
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
    assert[uc.reg_read(r)for r in regs]==list(expected.x),'full GPR'
    assert uc.reg_read(A.UC_ARM64_REG_PC)==expected.pc
    assert uc.reg_read(A.UC_ARM64_REG_SP)==expected.sp
    assert uc.reg_read(A.UC_ARM64_REG_PSTATE)>>28&15==expected.nzcv
    assert b''.join(uc.reg_read(A.UC_ARM64_REG_Q0+j).to_bytes(16,'little')for j in range(32))==bytes(expected.q)
    assert state.memory==expected_state.memory,'full RAM'
    assert ordered(state)==ordered(expected_state),'ordered read/write beats'
    return count

def check(q,kernel=DEFAULT_KERNEL):
    out=q/'sep-asc-constructor';assert not(out/'checks.json').exists(),'new checks already saved'
    artifacts=Path(__file__).resolve().parents[3]/'recovered-artifacts'
    out,source=build(kernel,artifacts,q);abi=s.load_abi(artifacts)
    words=[w for fn in source['functions']for w in fn['words']]
    code={int(w[0],16):bytes.fromhex(w[1])for w in words}
    sites={int(w[0],16):(int.from_bytes(bytes.fromhex(w[1]),'little'),w[2])for w in words if w[2]in('pacibsp','pacda','retab')}
    rows=[]
    def run(name,state,frame,c_entry=None,extra=None):
        initial=(copy.deepcopy(state),abi.Frame.from_buffer_copy(bytes(frame)));reference=copy.deepcopy(state)
        arch=m.Architecture(state,sites,m.LAB_KEYS);bus=m.Bus(state)
        engine=abi.Native(bus,arch,frame,out/'map/map.so');engine.run(RETURN)
        if not frame.error and frame.pc==RETURN:need=None
        elif frame.error==1:need=bus.required
        elif frame.error==2:need=dict(kind='allocator',pc=frame.x[30]-4,target=frame.pc,args=list(frame.x[:2]))
        else:raise AssertionError(s.snapshot(frame))
        s.save(out/(name+'.json.gz'),frame,state,dict(initial_frame=s.snapshot(initial[1]),required=need,
            architecture_events=arch.events,software_LAB_keys={k:list(map(hex,v))for k,v in m.LAB_KEYS.items()},
            LAB='explicit post-allocation raw storage ABI; allocator and metaclass construction are separate lifecycles',
            source='source.json',**(extra or{})))
        count=original(initial,sites,code,frame,state)
        if c_entry is not None:
            result=m.readable(reference,sites,c_entry,OBJECT,out/'constructor.so')
            assert result['required']==need,(name,result,need)
            assert result['status']==(1 if need is None else 0)
            assert{a:v for a,v in reference.memory.items()if not STACK<=a<STACK+STACK_SIZE}=={a:v for a,v in state.memory.items()if not STACK<=a<STACK+STACK_SIZE},'C persistent RAM'
            assert ordered(reference,True)==ordered(state,True),'C ordered IO'
            assert result['architecture_events']==[r for r in arch.events if r['operation']=='pacda'],'C vptr signing'
        else:
            assert ordered(reference,True)==ordered(state,True)==[],'allocator prefix has no persistent effects'
        row=dict(name=name,entry=hex(initial[1].pc),endpoint=hex(frame.pc),error=frame.error,required=need,
            original_instructions=count,full_Frame_RAM_order_equal=True,
            readable_C_persistent_RAM_order_and_vptr_equal=c_entry is not None,
            no_persistent_effects_prefix=c_entry is None,
            vptr_stores=[r for r in state.trace if r['op']=='store'and r['address']in(OBJECT,META)],
            pacda_events=[r for r in arch.events if r['operation']=='pacda'])
        rows.append(row)
        (out/'checks.json').write_text(json.dumps(dict(status='RUNNING',bound_words=source['bound_words'],paths=rows),indent=2)+'\n')
        return row
    state,frame=fixture(abi,source)
    made=run('complete-six-constructor-chain',state,frame,CTOR)
    assert made['required']is None and len(made['vptr_stores'])==6
    token=int.from_bytes(bytes(state.memory[OBJECT+j]for j in range(8)),'little')
    pointer,matched=s.authenticate48(token,s.blend(OBJECT,0xcda1),*m.LAB_KEYS['DA'],algorithm='qarma5',version='base')
    assert matched and pointer==B+0x7b1b4b8
    state,frame=fixture(abi,source);frame.pc=ALLOC
    run('real-allocator-call-pending',state,frame)
    assert frame.pc==B+0x8581240 and frame.x[0]==B+0x7b1bc68 and frame.x[1]==SIZE
    paused=s.snapshot(frame)
    # Separate explicit allocator-return storage ABI, not a successful run
    # of the pending allocation. Its actual caller prologue/PAC is retained.
    frame.pc=POST_ALLOC;frame.x[0]=OBJECT;frame.error=frame.detail=0
    pending=run('post-allocation-to-real-instance-count',state,frame,POST_ALLOC,
        dict(paused_allocator_frame=paused,allocator_return_storage_explicit=True,allocator_executed=False))
    assert frame.pc==B+0x857ee38 and pending['required']['address']==META+0x24
    state,frame=fixture(abi,source,True)
    static=run('actual-static-metaclass-to-type-view',state,frame,STATIC)
    assert frame.pc==B+0x857d8bc and static['required']['address']==B+0x7ae47c8
    report=dict(status='PASS',bound_words=source['bound_words'],new_original_instructions=sum(r['original_instructions']for r in rows),paths=rows,
        direct_constructor_returned=True,actual_final_vtable=hex(pointer),vptr_PACDA_STR_stages=6,
        allocation_completed=False,post_allocation_wrapper_returned=False,static_metaclass_returned=False,
        object_storage_bytes=SIZE,static_metaclass_cold_bytes=0x28,native_provider_start_completed=False,
        old_checks_reexecuted=False,next='real static OSMetaClass type-view flags/ExpansionData allocator lifecycle')
    (out/'checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--q',type=Path,required=True)
    p.add_argument('--kernel',type=Path,default=DEFAULT_KERNEL);check(**vars(p.parse_args()))
