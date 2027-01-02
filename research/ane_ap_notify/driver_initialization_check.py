"""New unified-key allocation input and same-Bus init/provider component checks."""
import argparse
import copy
import ctypes as C
import gzip
import json
from pathlib import Path
import types
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn import arm64_const as A
import driver_initialization as m

ctor,s=m.ctor,m.ctor.s


def ordered(state):
    return [r for r in state.trace if r['op'] in ('load','store') and
        not ctor.STACK<=r['address']<ctor.STACK+ctor.STACK_SIZE]


def original(initial,sites,code,expected,expected_state):
    state,frame=initial;bus=ctor.Bus(state);arch=m.Architecture(state,sites,m.KEYS)
    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM);uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    stop=int(expected.pc)
    for page in {stop&~0xfff}|{a&~0xfff for a in code}|{a&~0xfff for a in state.memory}:
        uc.mem_map(page,0x1000)
    for pc,data in code.items():uc.mem_write(pc,data)
    regs=list(range(A.UC_ARM64_REG_X0,A.UC_ARM64_REG_X0+29))+[A.UC_ARM64_REG_X29,A.UC_ARM64_REG_X30]
    count=0
    def instruction(u,pc,width,user):
        nonlocal count
        if pc==stop:u.emu_stop();return
        count+=1
        if pc not in sites:return
        word,op=sites[pc]
        if op in ('pacda','autda','pacia','autia'):
            pointer,modifier=u.reg_read(regs[word&31]),u.reg_read(regs[word>>5&31])
        elif op in ('braa','blraa'):
            pointer,modifier=u.reg_read(regs[word>>5&31]),u.reg_read(regs[word&31])
        else:pointer,modifier=u.reg_read(regs[30]),u.reg_read(A.UC_ARM64_REG_SP)
        value=arch.operation(pc,word,pointer,modifier)
        if op in ('pacda','autda','pacia','autia'):u.reg_write(regs[word&31],value)
        elif op in ('pacibsp','autibsp'):u.reg_write(regs[30],value)
        else:
            if op=='blraa':u.reg_write(regs[30],pc+4)
            u.reg_write(A.UC_ARM64_REG_PC,value);return
        u.reg_write(A.UC_ARM64_REG_PC,pc+4)
    def read(u,kind,a,n,value,user):
        bus.pc=u.reg_read(A.UC_ARM64_REG_PC);u.mem_write(a,bus.read(a,n))
    def write(u,kind,a,n,value,user):
        bus.pc=u.reg_read(A.UC_ARM64_REG_PC);bus.write(a,(value&((1<<(n*8))-1)).to_bytes(n,'little'))
    uc.hook_add(UC_HOOK_CODE,instruction);uc.hook_add(UC_HOOK_MEM_READ,read);uc.hook_add(UC_HOOK_MEM_WRITE,write)
    for reg,value in zip(regs,frame.x):uc.reg_write(reg,value)
    uc.reg_write(A.UC_ARM64_REG_SP,frame.sp);uc.reg_write(A.UC_ARM64_REG_PSTATE,frame.nzcv<<28|4)
    for j in range(32):uc.reg_write(A.UC_ARM64_REG_Q0+j,int.from_bytes(bytes(frame.q[j]),'little'))
    uc.emu_start(frame.pc,stop+4,count=20000)
    assert [uc.reg_read(r) for r in regs]==list(expected.x),'all GPR'
    assert uc.reg_read(A.UC_ARM64_REG_PC)==expected.pc
    assert uc.reg_read(A.UC_ARM64_REG_SP)==expected.sp
    assert uc.reg_read(A.UC_ARM64_REG_PSTATE)>>28&15==expected.nzcv
    assert b''.join(uc.reg_read(A.UC_ARM64_REG_Q0+j).to_bytes(16,'little') for j in range(32))==bytes(expected.q)
    assert state.memory==expected_state.memory,'full RAM'
    assert state.trace==expected_state.trace,'all ordered RAM effects'
    return count


def readable(state,sites,name,output):
    if name=='fresh-unified-constructor':
        inherited=types.SimpleNamespace(**dict(vars(ctor.inherited),LAB_KEYS=m.KEYS))
        function=types.FunctionType(ctor.readable.__code__,dict(ctor.readable.__globals__,
            Architecture=m.Architecture,inherited=inherited))
        return function(state,sites,ctor.CTOR,output/'driver_constructor.so')
    arch=m.Architecture(state,sites,m.KEYS);missing=[];exceptions=[]
    def protect(function,result=None):
        try:
            value=function()
            if result is not None:result[0]=value
            return 1
        except s.NeedInput as exc:missing.append(exc.detail);return 0
        except BaseException as exc:exceptions.append(exc);return 0
    @s.READ
    def read(ctx,pc,address,width,result):return protect(lambda:state.load(address,width,pc),result)
    @s.WRITE
    def write(ctx,pc,address,width,value):return protect(lambda:state.store(address,width,value,pc))
    @ctor.inherited.PAC
    def op(ctx,pc,pointer,modifier,result):return protect(lambda:arch.operation(pc,sites[pc][0],pointer,modifier),result)
    env=ctor.inherited.Environment(None,read,write,op)
    lib=C.CDLL(str(output/'driver_initialization.so'))
    if name=='fresh-provider-constructor':
        function=lib.ane_provider_construct;function.argtypes=[C.POINTER(ctor.inherited.Environment),s.U]
        status=function(C.byref(env),m.PROVIDER)
    else:
        function=lib.ane_publish_provider;function.argtypes=[C.POINTER(ctor.inherited.Environment),s.U,s.U]
        status=function(C.byref(env),ctor.OBJECT,m.PROVIDER)
    if exceptions:raise exceptions[0]
    return dict(status=status,required=missing[0] if missing else None,architecture_events=arch.events)


def check(kernel,artifacts,output):
    assert (output/'experiment.json').exists()
    assert not (output/'checks.json').exists(),'new inputs already recorded'
    source=m.build(kernel,artifacts,output);abi=s.load_abi(artifacts)
    words=[w for f in source['functions'] for w in f['words']]
    code={int(w[0],16):bytes.fromhex(w[1]) for w in words}
    sites={int(w[0],16):(int.from_bytes(bytes.fromhex(w[1]),'little'),w[2]) for w in words
        if w[2] in ('pacibsp','autibsp','retab','pacda','autda','pacia','autia','braa','blraa')}
    state,frame=ctor.fixture(abi,source)
    # New allocation input before construction, not a change to an old vptr.
    for address in range(ctor.OBJECT,ctor.OBJECT+ctor.SIZE):state.memory[address]=0
    m.install_static_loader_fields(state,source);ctor.put(state,ctor.META+0x24,4,1)
    rows=[];pending_native_frames={}
    def run(name,incoming,c_model=False):
        initial=(copy.deepcopy(state),abi.Frame.from_buffer_copy(bytes(incoming)))
        reference=copy.deepcopy(state)
        bus,arch=ctor.Bus(state),m.Architecture(state,sites,m.KEYS)
        engine=abi.Native(bus,arch,incoming,output/'map/map.so');engine.run(ctor.RETURN)
        assert (incoming.error==0 and incoming.pc==ctor.RETURN) or incoming.error==1,s.snapshot(incoming)
        need=bus.required if incoming.error else None
        s.save(output/(name+'.json.gz'),incoming,state,dict(LAB=m.LAB,initial_frame=s.snapshot(initial[1]),
            required=need,source='source.json',architecture_events=arch.events,
            software_LAB_keys={k:list(map(hex,v)) for k,v in m.KEYS.items()},
            pending_native_frames=pending_native_frames,
            native_provider=False,native_registry_initialized=False,old_RAM_imported=False))
        count=original(initial,sites,code,incoming,state)
        if c_model:
            r=readable(reference,sites,name,output)
            assert r['required']==need,(r,need)
            assert r['status']==(0 if need else 1)
            persistent=lambda st:{a:v for a,v in st.memory.items() if not ctor.STACK<=a<ctor.STACK+ctor.STACK_SIZE}
            assert persistent(reference)==persistent(state),'C persistent RAM'
            assert ordered(reference)==ordered(state),'C ordered effects'
        row=dict(name=name,instructions=count,initial_frame=s.snapshot(initial[1]),final_frame=s.snapshot(incoming),
            required=need,Unicorn_full_Frame_RAM_order_equal=True,readable_C_persistent_equal=c_model,
            writes=[r for r in state.trace[len(initial[0].trace):] if r['op']=='store'])
        rows.append(row);return incoming
    frame=run('fresh-unified-constructor',frame,True)
    token=int.from_bytes(bytes(state.memory[ctor.OBJECT+j] for j in range(8)),'little')
    pointer,matched=s.authenticate48(token,s.blend(ctor.OBJECT,0xcda1),*m.KEYS['DA'],algorithm='qarma5',version='base')
    assert matched and pointer==ctor.VTABLE
    init=m.new_call(abi,frame,m.INIT,{0:ctor.OBJECT,1:0},0x741f00)
    init=run('real-H11-init-to-registry-runtime-flags',init)
    assert init.pc==m.B+0x85fb4b8 and init.detail==m.B+0x7ae5608
    pending_native_frames['registry_init']=dict(frame=s.snapshot(init),required=rows[-1]['required'])
    init_frame=bytes(init)
    for j in range(m.PROVIDER_SIZE):
        assert m.PROVIDER+j not in state.memory
        state.memory[m.PROVIDER+j]=0
    ctor.put(state,m.PROVIDER_META+0x24,4,1)
    provider=m.new_call(abi,frame,m.PROVIDER_CTOR,{0:m.PROVIDER},0x742f00)
    provider=run('fresh-provider-constructor',provider,True)
    assert provider.pc==ctor.RETURN and provider.x[0]==m.PROVIDER
    native=m.new_call(abi,frame,m.START,{0:ctor.OBJECT,1:m.PROVIDER},0x743f00)
    native=run('native-start-entry-live-guard-pending',native)
    assert native.pc==m.B+0x8eb30d4 and native.detail==m.B+0xab4d000
    pending_native_frames['native_start']=dict(frame=s.snapshot(native),required=rows[-1]['required'])
    # Explicit sourced caller component ABI after logging, independent stack;
    # base start, metacast, getter and +1f0 publication execute as real code.
    component=m.new_call(abi,frame,m.START_COMPONENT,{19:ctor.OBJECT,20:m.PROVIDER},0x745f00)
    component=run('real-provider-cast-publication-to-initializer-guard',component,True)
    assert component.pc==m.B+0x8eb1340 and component.detail==m.B+0xab4d000
    assert int.from_bytes(bytes(state.memory[ctor.OBJECT+0x1f0+j] for j in range(8)),'little')==m.PROVIDER
    assert int.from_bytes(bytes(state.memory[ctor.OBJECT+j] for j in range(8)),'little')==token
    assert bytes(init)==init_frame
    report=dict(status='PASS',bound_words=source['bound_words'],new_paths=len(rows),
        new_original_instructions=sum(r['instructions'] for r in rows),old_checks_reexecuted=0,
        unified_main_ANE_profile=True,old_constructor_vptr_resigned=False,
        new_allocation_input='zeroed fresh storage; public OSObject typed Z_WAITOK_ZERO contract',
        constructor_returned=True,driver=hex(ctor.OBJECT),driver_signed_vptr=hex(token),
        native_init_stop=hex(init.pc),native_init_required=rows[1]['required'],
        provider=hex(m.PROVIDER),provider_actual_class='AppleARMIODevice',provider_native=False,
        real_driver_1f0_store=hex(m.B+0x8eb3158),provider_result='actual original safeMetaCast return',
        native_start_stop=hex(native.pc),component_stop=hex(component.pc),
        config_entered=False,correct_lifecycle_next='finish native registry init, actual attachment/provider state and live guard before full start/initializer/config',paths=rows)
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:v for k,v in report.items() if k!='paths'},indent=2))


def finalize_saved(output,artifacts):
    """Only serialize/check saved Frames and disjoint stacks; no target replay."""
    read=lambda path:json.loads(gzip.open(path,'rt').read())
    expand=lambda saved:{int(block['address'],16)+j:byte for block in saved['memory']
        for j,byte in enumerate(bytes.fromhex(block['data_hex']))}
    last=output/'real-provider-cast-publication-to-initializer-guard.json.gz'
    saved=read(last);memory=expand(saved);pending={};stacks=[]
    for role,name in [('registry_init','real-H11-init-to-registry-runtime-flags'),
                      ('native_start','native-start-entry-live-guard-pending')]:
        old=read(output/(name+'.json.gz'));before=expand(old)
        low,high=int(old['frame']['sp'],16),int(old['initial_frame']['sp'],16)
        assert all(memory[a]==before[a] for a in range(low,high)),role+' stack modified'
        pending[role]=dict(frame=old['frame'],required=old['required'])
        stacks.append(dict(role=role,start=hex(low),end=hex(high),bytes=high-low,unchanged=True))
    saved['pending_native_frames']=pending
    with gzip.open(last,'wt') as stream:json.dump(saved,stream,separators=(',',':'))
    # Align inherited binder annotations with the new allocation/key inputs.
    path=output/'source.json';source=json.loads(path.read_text())
    source['functional_ABI']=dict(raw_storage=source['raw_storage_ABI'],
        counters='explicit existing-instance count=1 for H11ANEIn and AppleARMIODevice; actual LDADD makes each 2',
        PAuth='unified main ANE APIA/APIB and independently scoped pool APDA; new fresh construction',
        caller_component='8eb3118 entry X19=driver, X20=target-constructed provider; skips earlier live guard/log prologue',
        lifecycle_complete=False)
    source['config_handoff']=dict(entry=hex(ctor.CONFIG),
        prerequisite='actual initializer 8eb1308 must return before original call8eb316c enters config',
        current_stop=hex(m.B+0x8eb1340),required_live_guard=hex(m.B+0xab4d000),config_entered=False)
    path.write_text(json.dumps(source,indent=2)+'\n')
    loaded,state,abi,frame,bus,arch=m.load_checkpoint(last,artifacts)
    assert s.snapshot(frame)==saved['frame'] and state.memory==memory
    assert bus.state is state and arch.keys==m.KEYS and loaded['pending_native_frames']==pending
    report=dict(status='PASS',full_Frame_RAM_restored=True,same_Bus_State=True,
        unified_key_scope_retained=True,preserved_native_stacks=stacks,
        original_instructions_reexecuted=0,checkpoint=last.name)
    (output/'component-recovery-check.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('kernel','artifacts','output'):p.add_argument('--'+key,type=Path,required=True)
    p.add_argument('--finalize-saved',action='store_true')
    args=p.parse_args()
    if args.finalize_saved:finalize_saved(args.output,args.artifacts)
    else:check(args.kernel,args.artifacts,args.output)
