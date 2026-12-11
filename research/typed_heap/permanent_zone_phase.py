"""Ordered ancestor: real zone_init record -> dispatcher phase -> startup log.

Start before allocator's preemption increment. No outputs from the later
628-instruction dependency diagnostic are transferred to this branch.
"""
import argparse,ast,copy,ctypes as C,json,subprocess,textwrap,types
from pathlib import Path
import permanent_zone_init as prior
import thread_inventory as thread
import policy_startup as policy
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from capstone.arm64 import *
from unicorn import Uc
v,s,B=prior.v,prior.s,prior.B
PARENT='typed-thread-inventory/thread-publication.json.gz'
ENTRY,AFTER_LOG,RECORD,PHASE=B+0x8730ccc,B+0x8730ce8,B+0xac70cb0,B+0x7a92e04
STACK,SP=0x820000,0x827f00

class State(prior.State):pass

def oracle_engine(*args,**kwargs):
    engine=Uc(*args,**kwargs);native_map=engine.mem_map;mapped=set()
    def pages(address,size,*args,**kwargs):
        for page in set(range(address,address+size,4096))|{PHASE&~4095}:
            if page not in mapped:
                native_map(page,4096,*args,**kwargs);mapped.add(page)
    engine.mem_map=pages;return engine

def build(q,kernel,artifacts,out):
    raw,outer,image,fixups=v.image_binding(kernel)
    r77=artifacts/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    lift=artifacts/'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    ns=dict(vars(v));tree=ast.parse(lift.read_text())
    exec(compile(ast.Module(body=[n for n in tree.body if isinstance(n,ast.FunctionDef)],type_ignores=[]),str(lift),'exec'),ns)
    script=(r77/'build.py').read_text();loop=next(n for n in ast.walk(ast.parse(script))
        if isinstance(n,ast.For)and isinstance(n.target,ast.Name)and n.target.id=='i'
        and isinstance(n.iter,ast.Name)and n.iter.id=='decoded')
    translator=textwrap.dedent(ast.get_source_segment(script,loop))
    cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True;functions=[];cases=[]
    for name,a,z in[('dispatcher_record_phase_and_log_call',ENTRY,AFTER_LOG),
        ('kernel_startup_log',*thread.function_bounds(raw,outer,B+0x805340c))]:
        data=bytes(image.raw_byte(a+j)for j in range(z-a))
        ctx=dict(vars(v),ns=ns,raw=data,off=0,va=a,decoded=list(cs.disasm(data,a)),
            cases=[],words=[],unsupported=[],calls=set(),emitted=set())
        exec(compile(translator,__file__+':R77','exec'),ctx)
        assert not ctx['unsupported'],ctx['unsupported']
        functions.append(dict(name=name,entry=hex(a),end=hex(z),words=ctx['words']));cases+=ctx['cases']
    header=bytes(image.raw_byte(RECORD+j)for j in range(8));assert header==bytes.fromhex('0700000000000000')
    callback=fixups[RECORD+8];assert callback['target']==B+0x8731ac0
    source=dict(parent=PARENT,functions=functions,record=dict(address=hex(RECORD),header=header.hex(),
        callback_slot=hex(RECORD+8),callback=callback,authenticated_slot_consumed=False),
        explicit_context_ABI=dict(X22=hex(RECORD),X19='ZALLOC upto=7',X20=hex(B+0x7a92000),
            source='actual zone_init startup declaration; no complete startup cursor/sort claim'),
        output_extent=dict(address=hex(PHASE),end=hex(PHASE+4)),
        earlier_628_RAM_or_outputs_imported=False,whole_startup_completed=False,
        public_sources=['osfmk/kern/startup.c:348-384','osfmk/kern/startup.c:400-419',
            'osfmk/kern/zalloc.c:10400-10466'])
    # Keep the already-bound constructor code ready for the ordered successor;
    # no constructor state or 628-input result is read here.
    previous=q/'typed-permanent-zone-init/map'
    old=json.loads((previous/'source-receipt.json').read_text())
    source['functions']+=old['functions'];source['constructor_code_source']=str(previous)
    directory=out/'map';directory.mkdir(exist_ok=True)
    (directory/'lifted.inc').write_text('\n'.join(cases)+'\n'+(previous/'lifted.inc').read_text())
    for name in('map.c','map.h'):(directory/name).write_bytes((r77/name).read_bytes())
    (directory/'source-receipt.json').write_text(json.dumps(source,indent=2)+'\n')
    (out/'source.json').write_text(json.dumps(source,indent=2)+'\n')
    (out/'target.asm').write_text('\n'.join(' '.join(w)for f in functions[:2]for w in f['words'])+'\n')
    subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(directory/'map.so'),str(directory/'map.c')],check=True)
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(out/'reference.so'),
        str(Path(__file__).with_suffix('.c'))],check=True)
    return source

def filtered(state):return{a:x for a,x in state.memory.items()if not STACK<=a<STACK+0x8000}
def accesses(state):return policy.check.ordered_bytes(r for r in state.trace if not STACK<=r['address']<STACK+0x8000)

def run(q,kernel=v.DEFAULT_KERNEL):
    out=q/'typed-permanent-zone-phase';out.mkdir(exist_ok=True)
    assert not(out/'checks.json').exists(),'new ordered ancestor phase already saved'
    artifacts=Path(__file__).resolve().parents[3]/'recovered-artifacts';source=build(q,kernel,artifacts,out)
    abi=s.load_abi(artifacts);saved,restored,ancestor=policy.restore(q/PARENT,source,abi)
    state=State(memory=restored.memory,proofs=restored.proofs,trace=restored.trace,source=source)
    State.output_extents=((PHASE,PHASE+4),)
    registers={k:int(x,16)for k,x in saved['registers'].items()}
    keys={k:tuple(int(x,16)for x in p)for k,p in saved['software_LAB_keys'].items()}
    preempt=bytes(state.memory[thread.THREAD+0x1a8+j]for j in range(4));assert preempt==bytes(4)
    assert saved['paused_policy_frame']['pc']==hex(policy.MRS)
    assert not any(PHASE+j in state.memory for j in range(4))
    assert not any(prior.ZONE+0x80+j in state.memory for j in range(4))
    assert not any(STACK+j in state.memory for j in range(0x8000))
    assert not any(RECORD+j in state.memory for j in range(8))
    state.memory.update((STACK+j,0xcc)for j in range(0x8000))
    state.memory.update((RECORD+j,x)for j,x in enumerate(bytes.fromhex(source['record']['header'])))
    frame=abi.Frame();frame.x[:]=[0xABCD000000000000+j for j in range(31)]
    frame.x[22]=RECORD;frame.x[19]=7;frame.x[20]=B+0x7a92000
    frame.pc=ENTRY;frame.sp=SP;frame.nzcv=9;C.memset(C.addressof(frame.q),0xbc,C.sizeof(frame.q))
    initial=(copy.deepcopy(state),abi.Frame.from_buffer_copy(bytes(frame)));reference=copy.deepcopy(state)
    words=[w for f in source['functions']for w in f['words']]
    code={int(w[0],16):bytes.fromhex(w[1])for w in words}
    sites={int(w[0],16):(int.from_bytes(bytes.fromhex(w[1]),'little'),w[2])for w in words
        if w[2]in('pacibsp','retab','autibsp','pacia','blraa','mrs','wfe')}
    arch=prior.Architecture(state,sites,keys,registers)
    if(out/'target-checkpoint.json.gz').exists():
        executed,restored,frame=policy.restore(out/'target-checkpoint.json.gz',source,abi)
        assert executed['check']['status']=='TARGET_EXECUTED'
        state=State(memory=restored.memory,proofs=restored.proofs,trace=restored.trace,source=source)
        bus=prior.SerialBus(state);bus.required=executed['required']
    else:
        bus=prior.SerialBus(state)
        abi.Native(bus,arch,frame,out/'map/map.so').run(AFTER_LOG)
        s.save(out/'target-checkpoint.json.gz',frame,state,dict(check=dict(status='TARGET_EXECUTED'),
            paused_policy_frame=saved['paused_policy_frame'],required=bus.required or arch.required,
            registers=saved['registers'],software_LAB_keys=saved['software_LAB_keys']))
    rawcheck=types.FunctionType(policy.original.__code__,dict(policy.original.__globals__,
        s=types.SimpleNamespace(Bus=prior.SerialBus),Uc=oracle_engine,
        Architecture=lambda st,si,ke:prior.Architecture(st,si,ke,registers)))
    count=rawcheck(initial,code,sites,frame,state,keys)
    assert frame.error==1 and frame.pc==B+0x8053434,(s.snapshot(frame),bus.required)
    failures=[];exceptions=[]
    @s.READ
    def read(ctx,pc,a,n,result):
        try:result[0]=reference.load(a,n,pc);return 1
        except s.NeedInput as ex:failures.append(ex.detail);return 0
        except BaseException as ex:exceptions.append(ex);return 0
    @s.WRITE
    def write(ctx,pc,a,n,value):
        try:reference.store(a,n,value,pc);return 1
        except BaseException as ex:exceptions.append(ex);return 0
    lib=C.CDLL(str(out/'reference.so'));lib.permanent_dispatch_phase.argtypes=[C.POINTER(v.Environment),s.U,s.U]
    env=v.Environment(None,read,write);assert lib.permanent_dispatch_phase(C.byref(env),RECORD,7)==0
    if exceptions:raise exceptions[0]
    assert failures==[bus.required]
    assert filtered(reference)==filtered(state)and accesses(reference)==accesses(state)
    phase=int.from_bytes(bytes(state.memory[PHASE+j]for j in range(4)),'little');assert phase==6
    assert bytes(state.memory[thread.THREAD+0x1a8+j]for j in range(4))==preempt
    assert not any(prior.ZONE+0x80+j in state.memory for j in range(4))
    row=dict(status='PASS',new_original_instructions=count,stop=hex(frame.pc),required=bus.required,
        phase_produced=phase,actual_phase_writer=hex(B+0x8730cdc),full_Frame_RAM_ordered_byte_accesses_equal=True,
        independent_C_persistent_RAM_ordered_bytes_equal=True,source_checkpoint=PARENT,
        earlier_628_RAM_or_outputs_imported=False,old_inputs_reexecuted=False,
        thread_preemption=0,allocator_resumed=False,permanent_constructor_entered=False,
        dispatcher_callback_auth_slot_consumed=False,whole_startup_cursor_and_sort_completed=False,
        next_dependency='kernel_startup_log.logged @K+abc8120; constructor follows actual log return')
    s.save(out/'checkpoint.json.gz',frame,state,dict(check=row,paused_policy_frame=saved['paused_policy_frame'],
        ancestor_publication_frame=s.snapshot(ancestor),software_LAB_keys=saved['software_LAB_keys'],
        registers=saved['registers'],publications=saved['publications'],output_extents=[source['output_extent']],
        LAB='ordered ancestor branch; explicit real ZALLOC record context; phase writer then log prefix'))
    (out/'checks.json').write_text(json.dumps(row,indent=2)+'\n');print(json.dumps(row,indent=2))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--q',type=Path,required=True)
    p.add_argument('--kernel',type=Path,default=v.DEFAULT_KERNEL);run(**vars(p.parse_args()))
