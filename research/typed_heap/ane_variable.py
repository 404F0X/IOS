"""Target VAR/data-only ingestion on the existing fresh typed-view Bus."""
import argparse, ast, copy, ctypes as C, gzip, json, subprocess, textwrap
from pathlib import Path
import sep_views as v
import sep_views_check as check
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import *

s, B = v.s, v.B
VIEW, ASSIGN = B+0x7c2efc0, B+0x872d97c
DATA_HEAP = B+0x79d74b0
PARSER_SP = v.SP-0x4000


def build(kernel, artifacts, q):
    out=q/'ane-typed-variable'; out.mkdir(exist_ok=True)
    _,_,image,_=v.image_binding(kernel)
    data=bytes(image.raw_byte(ASSIGN+n) for n in range(0x10c))
    cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
    r77=artifacts/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    lift=artifacts/'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    ns=dict(vars(v))
    exec(compile(ast.Module(body=[n for n in ast.parse(lift.read_text()).body
        if isinstance(n,ast.FunctionDef)],type_ignores=[]),str(lift),'exec'),ns)
    tree=ast.parse((r77/'build.py').read_text())
    loop=next(n for n in ast.walk(tree) if isinstance(n,ast.For) and isinstance(n.target,ast.Name)
        and n.target.id=='i' and isinstance(n.iter,ast.Name) and n.iter.id=='decoded')
    translate=textwrap.dedent(ast.get_source_segment((r77/'build.py').read_text(),loop))
    context=dict(vars(v),ns=ns,raw=data,off=0,va=ASSIGN,decoded=list(cs.disasm(data,ASSIGN)),
        cases=[],words=[],unsupported=[],calls=set(),emitted=set())
    exec(compile(translate,__file__+':R77','exec'),context)
    assert not context['unsupported'],context['unsupported']
    parent=q/'sep-typed-views/map'
    retained=json.loads((parent/'source-receipt.json').read_text())['functions']
    functions=retained+[dict(name='kalloc_type_assign_zone_var',entry=hex(ASSIGN),
        end=hex(ASSIGN+len(data)),words=context['words'])]
    declaration=bytes(image.raw_byte(VIEW+0x48+n) for n in range(4))
    assert declaration==bytes.fromhex('6c000000')
    source=dict(kernel=str(kernel),functions=functions,new_words=len(context['words']),
        declaration=dict(address=hex(VIEW),name='site.H11ANEThermalSensorEntry',
            flags_address=hex(VIEW+0x48),flags=int.from_bytes(declaration,'little'),width=0x50,
            scope='compiler declaration before first ingestion; no live heap/stats input'),
        parent='sep-typed-views-meta/fifth-checkpoint.json.gz',
        public_source='xnu-10063.141.1/osfmk/kern/kalloc.c:621..646,902..952',
        data_heap=dict(index=0,address=hex(DATA_HEAP)),
        whole_startup_completed=False)
    directory=out/'map';directory.mkdir(exist_ok=True)
    (directory/'lifted.inc').write_text((parent/'lifted.inc').read_text()+'\n'+'\n'.join(context['cases'])+'\n')
    for name in ('map.c','map.h'):(directory/name).write_bytes((parent/name).read_bytes())
    (directory/'source-receipt.json').write_text(json.dumps(source,indent=2)+'\n')
    (out/'source.json').write_text(json.dumps(source,indent=2)+'\n')
    (out/'assign-var.asm').write_text('\n'.join(' '.join(w) for w in context['words'])+'\n')
    subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(directory/'map.so'),str(directory/'map.c')],check=True)
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
        '-o',str(out/'ane_variable.so'),str(Path(__file__).with_suffix('.c'))],check=True)
    return out,source


def initial(q,source):
    with gzip.open(q/source['parent'],'rt') as stream:saved=json.load(stream)
    assert saved['check']['status']=='PASS' and saved['check']['scratch_count']==5
    state=s.State(source=source,trace=saved['trace'])
    for block in saved['memory']:
        address=int(block['address'],16)
        state.memory.update((address+n,b) for n,b in enumerate(bytes.fromhex(block['data_hex'])))
    assert not any(VIEW+n in state.memory for n in range(0x50))
    v.put(state,VIEW+0x48,4,source['declaration']['flags'])
    assert not any(DATA_HEAP+n in state.memory for n in range(2))
    return saved,state


def run(q,kernel=v.DEFAULT_KERNEL):
    artifacts=Path(__file__).resolve().parents[3]/'recovered-artifacts'
    assert not(q/'ane-typed-variable/checks.json').exists(),'new VAR input already retained'
    out,source=build(kernel,artifacts,q);abi=s.load_abi(artifacts)
    saved,state=initial(q,source)
    pending=saved['paused_metaclass_frame'];pending_low=int(pending['sp'],16)&~0x7fff
    pending_stack=bytes(state.memory[pending_low+n] for n in range(0x8000))
    frame=abi.Frame();frame.x[:]=[0xabcd000000000000+n for n in range(31)]
    args=[2,VIEW,VIEW+0x50,v.COUNT,0,0];frame.x[:6]=args
    frame.x[30]=v.RETURN;frame.pc=v.COPY;frame.sp=PARSER_SP;frame.nzcv=9
    C.memset(C.addressof(frame.q),0xbc,C.sizeof(frame.q))
    before=(copy.deepcopy(state),abi.Frame.from_buffer_copy(bytes(frame)))
    reference=copy.deepcopy(state)
    words=[w for fn in source['functions'] for w in fn['words']]
    code={int(w[0],16):bytes.fromhex(w[1]) for w in words}
    sites={int(w[0],16):(int.from_bytes(bytes.fromhex(w[1]),'little'),w[2])
        for w in words if w[2] in ('pacibsp','retab')}
    keys={k:tuple(int(x,16) for x in pair) for k,pair in saved['software_LAB_keys'].items()}
    bus=s.Bus(state);arch=s.Architecture(state,sites,keys)
    abi.Native(bus,arch,frame,out/'map/map.so').run(v.RETURN)
    assert frame.error==1 and frame.pc==B+0x872d9e4 and bus.required['address']==DATA_HEAP
    count=check.original(before,code,sites,frame,state)
    result=readable(reference,args,PARSER_SP,out/'ane_variable.so')
    assert result==dict(status=0,required=bus.required)
    assert check.persistent(reference)==check.persistent(state)
    assert check.ordered(reference)==check.ordered(state)
    def value(address,width):return int.from_bytes(bytes(state.memory[address+n] for n in range(width)),'little')
    assert value(VIEW+0x48,4)==0x806c and value(v.COUNT,8)==5
    assert not any(VIEW+n in state.memory for n in range(0x48))
    assert bytes(state.memory[pending_low+n] for n in range(0x8000))==pending_stack
    report=dict(status='PASS',new_original_instructions=count,new_bound_words=source['new_words'],
        flags='0x806c',variant=2,data_heap_index=0,scratch_count=5,stop_pc=hex(frame.pc),
        required=bus.required,whole_Frame_RAM_ordered_accesses_equal=True,
        independent_C_persistent_RAM_ordered_accesses_equal=True,
        pending_metaclass_Frame_stack_and_recipient_keys_retained=True,
        native_ANE_allocator_or_startup_completed=False,old_inputs_reexecuted=False)
    s.save(out/'checkpoint.json.gz',frame,state,dict(check=report,initial_frame=s.snapshot(before[1]),
        LAB='same fresh typed-view Bus; explicit variable-view first-ingestion ABI',
        paused_metaclass_frame=pending,software_LAB_keys=saved['software_LAB_keys'],
        source='source.json',required=bus.required))
    (out/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report))


def readable(state,args,incoming_sp,library,*,consumer=False):
    missing,exceptions=[],[]
    def protect(fn,out=None):
        try:
            value=fn()
            if out is not None:out[0]=value
            return 1
        except s.NeedInput as exc:missing.append(exc.detail);return 0
        except BaseException as exc:exceptions.append(exc);return 0
    @s.READ
    def read(ctx,pc,a,n,out):return protect(lambda:state.load(a,n,pc),out)
    @s.WRITE
    def write(ctx,pc,a,n,value):return protect(lambda:state.store(a,n,value,pc))
    env=v.Environment(None,read,write);lib=C.CDLL(str(library))
    if consumer:
        method=lib.ane_variable_consumer;method.argtypes=[C.POINTER(v.Environment),s.U]
        status=method(C.byref(env),args[0])
    else:
        method=lib.ane_variable;method.argtypes=[C.POINTER(v.Environment),C.POINTER(s.U),s.U]
        argv=(s.U*6)(*args);status=method(C.byref(env),argv,incoming_sp)
    if exceptions:raise exceptions[0]
    return dict(status=status,required=missing[0] if missing else None)


def restore(path,source,artifacts):
    """Recover this own paused VAR parser without admitting heap fields."""
    with gzip.open(path,'rt') as stream:saved=json.load(stream)
    if saved.get('LAB')!='same fresh typed-view Bus; explicit variable-view first-ingestion ABI':
        raise ValueError('own variable-view lifecycle required')
    state=s.State(source=source,trace=saved['trace'],proofs=saved['proofs'])
    for block in saved['memory']:
        address=int(block['address'],16)
        state.memory.update((address+n,b) for n,b in enumerate(bytes.fromhex(block['data_hex'])))
    abi=s.load_abi(artifacts);frame=abi.Frame();old=saved['frame']
    frame.x[:]=[int(value,16) for value in old['x']]
    for name in ('pc','sp','nzcv','detail'):setattr(frame,name,int(old[name],16))
    frame.error=old['error'];C.memmove(C.addressof(frame.q),bytes.fromhex(old['q']),C.sizeof(frame.q))
    keys={k:tuple(int(x,16) for x in pair) for k,pair in saved['software_LAB_keys'].items()}
    return saved,state,abi,frame,keys


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--q',type=Path,required=True)
    parser.add_argument('--kernel',type=Path,default=v.DEFAULT_KERNEL)
    run(**vars(parser.parse_args()))
