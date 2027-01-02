"""Complete data-only linking under an explicit initial/default-policy ABI."""
import argparse,ast,copy,ctypes as C,gzip,json,subprocess,textwrap
from pathlib import Path
import ane_variable as m
v,s,B=m.v,m.s,m.B

OPTIONS=B+0x79d1a18
ENTRY=B+0x8026c54
END=B+0x8026cc4
CONSUMER_SP=0x721f00


def build(q,kernel,artifacts):
    out=q/'ane-typed-variable-data';out.mkdir(exist_ok=True)
    parent=q/'ane-typed-variable/map'
    source=json.loads((q/'ane-typed-variable/source.json').read_text())
    _,_,image,_=v.image_binding(kernel)
    initial_heap=bytes(image.raw_byte(m.DATA_HEAP+n) for n in range(24))
    options=bytes(image.raw_byte(OPTIONS+n) for n in range(8))
    stats=bytes(image.raw_byte(m.VIEW+8+n) for n in range(8))
    assert initial_heap==bytes(24) and options==stats==bytes(8)
    source['declaration_inputs']=dict(data_heap_zero=initial_heap.hex(),kt_options_default=options.hex(),
        view_stats_initial_null=stats.hex(),
        lifecycle='new separate pre-ingestion/default-policy method ABI; not device runtime observation',
        native_committed_policy_known=False,view_list_initially_empty=True,
        source='kalloc.c:201,447,621..646; kalloc_type_heap_init excludes fake data-heap index0')
    source['parent']='sep-typed-views-meta/fifth-checkpoint.json.gz'
    source['new_words']=((END-ENTRY)//4)
    # Reuse accepted parser/assignment code. Only the actual runtime consumer
    # prefix is newly bound; no earlier original-word execution is replayed.
    lift=artifacts/'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    ns=dict(vars(v));exec(compile(ast.Module(body=[n for n in ast.parse(lift.read_text()).body
        if isinstance(n,ast.FunctionDef)],type_ignores=[]),str(lift),'exec'),ns)
    r77=artifacts/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    text=(r77/'build.py').read_text()
    loop=next(n for n in ast.walk(ast.parse(text)) if isinstance(n,ast.For) and isinstance(n.target,ast.Name)
        and n.target.id=='i' and isinstance(n.iter,ast.Name) and n.iter.id=='decoded')
    raw=bytes(image.raw_byte(ENTRY+n) for n in range(END-ENTRY))
    cs=m.Cs(m.CS_ARCH_ARM64,m.CS_MODE_ARM);cs.detail=True
    context=dict(vars(v),ns=ns,raw=raw,off=0,va=ENTRY,decoded=list(cs.disasm(raw,ENTRY)),
        cases=[],words=[],unsupported=[],calls=set(),emitted=set())
    exec(compile(textwrap.dedent(ast.get_source_segment(text,loop)),__file__+':R77','exec'),context)
    assert not context['unsupported'],context['unsupported']
    source['functions']=source['functions']+[dict(name='kalloc_ext_tagged_variable_prefix',
        entry=hex(ENTRY),end=hex(END),words=context['words'])]
    directory=out/'map';directory.mkdir(exist_ok=True)
    for name in ('map.c','map.h'):(directory/name).write_bytes((parent/name).read_bytes())
    (directory/'lifted.inc').write_text((parent/'lifted.inc').read_text()+'\n'+'\n'.join(context['cases'])+'\n')
    (directory/'source-receipt.json').write_text(json.dumps(source,indent=2)+'\n')
    (out/'source.json').write_text(json.dumps(source,indent=2)+'\n')
    subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(directory/'map.so'),str(directory/'map.c')],check=True)
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(out/'ane_variable.so'),
        str(Path(m.__file__).with_suffix('.c'))],check=True)
    return out,source


def fresh(q,source):
    saved,state=m.initial(q,source)
    decl=source['declaration_inputs']
    for address,field in ((m.DATA_HEAP,'data_heap_zero'),(OPTIONS,'kt_options_default'),
                          (m.VIEW+8,'view_stats_initial_null')):
        data=bytes.fromhex(decl[field]);assert not any(address+n in state.memory for n in range(len(data)))
        state.memory.update((address+n,b) for n,b in enumerate(data))
    # Explicit writable destination storage. Their first target access is ST,
    # and the exact produced values are checked against the store trace.
    state.memory.update((m.VIEW+0x18+n,0xcc) for n in range(10))
    return saved,state


def frame(abi):
    f=abi.Frame();f.x[:]=[0xabcd000000000000+n for n in range(31)]
    f.pc=v.COPY;f.sp=m.PARSER_SP;f.x[:6]=[2,m.VIEW,m.VIEW+0x50,v.COUNT,0,0]
    f.x[30]=v.RETURN;f.nzcv=9;C.memset(C.addressof(f.q),0xbc,C.sizeof(f.q))
    return f


def run(q,kernel=v.DEFAULT_KERNEL):
    artifacts=Path(__file__).resolve().parents[3]/'recovered-artifacts'
    out=q/'ane-typed-variable-data';assert not(out/'checks.json').exists(),'new data-view ABI already saved'
    out,source=build(q,kernel,artifacts);abi=s.load_abi(artifacts)
    saved,state=fresh(q,source);f=frame(abi)
    before=(copy.deepcopy(state),abi.Frame.from_buffer_copy(bytes(f)));reference=copy.deepcopy(state)
    words=[w for fn in source['functions'] for w in fn['words']]
    code={int(w[0],16):bytes.fromhex(w[1]) for w in words}
    sites={int(w[0],16):(int.from_bytes(bytes.fromhex(w[1]),'little'),w[2]) for w in words if w[2] in ('pacibsp','retab')}
    keys={k:tuple(int(x,16) for x in pair) for k,pair in saved['software_LAB_keys'].items()}
    bus=s.Bus(state);arch=s.Architecture(state,sites,keys)
    abi.Native(bus,arch,f,out/'map/map.so').run(v.RETURN)
    assert not f.error and f.pc==v.RETURN
    first=m.check.original(before,code,sites,f,state)
    result=m.readable(reference,[2,m.VIEW,m.VIEW+0x50,v.COUNT,0,0],m.PARSER_SP,out/'ane_variable.so')
    assert result==dict(status=1,required=None)
    assert m.check.persistent(reference)==m.check.persistent(state) and m.check.ordered(reference)==m.check.ordered(state)
    def value(a,n):return int.from_bytes(bytes(state.memory[a+j] for j in range(n)),'little')
    assert value(m.VIEW+0x20,2)==0 and value(m.VIEW+0x18,8)==0
    assert value(m.DATA_HEAP+0x10,8)==m.VIEW and value(v.COUNT,8)==5
    assert value(m.VIEW+8,8)==0 and value(m.VIEW+0x48,4)==0x806c
    stores=[row for row in state.trace if row['op']=='store' and row['pc'] in (B+0x872d9e8,B+0x872da58,B+0x872da5c)]
    assert [(row['address'],row['value']) for row in stores]==[(m.VIEW+0x20,0),(m.VIEW+0x18,0),(m.DATA_HEAP+0x10,m.VIEW)]
    # Save this passed producer before running a dependent allocator entry.
    s.save(out/'linked-checkpoint.json.gz',f,state,dict(check=dict(status='PASS',new_original_instructions=first),
        LAB='separate initial data-heap/default-kt component ABI; no observed device policy',
        declaration_inputs=source['declaration_inputs'],paused_metaclass_frame=saved['paused_metaclass_frame'],
        software_LAB_keys=saved['software_LAB_keys'],source='source.json'))
    before=(copy.deepcopy(state),abi.Frame.from_buffer_copy(bytes(f)))
    for target in (f,before[1]):
        target.pc=ENTRY;target.sp=CONSUMER_SP;target.x[:4]=[m.VIEW|1,96,0x1f1004,0]
        target.x[30]=v.RETURN;target.error=target.detail=0
    # C reuses its own corresponding producer state, not the target's result.
    f.pc=ENTRY
    bus=s.Bus(state);arch=s.Architecture(state,sites,keys)
    abi.Native(bus,arch,f,out/'map/map.so').run(v.RETURN)
    assert f.error==1 and f.pc==B+0x8026cc0 and bus.required['address']==B+0x7ad5e76
    second=m.check.original(before,code,sites,f,state)
    result=m.readable(reference,[m.VIEW|1],CONSUMER_SP,out/'ane_variable.so',consumer=True)
    assert result==dict(status=0,required=bus.required)
    assert m.check.persistent(reference)==m.check.persistent(state) and m.check.ordered(reference)==m.check.ordered(state)
    report=dict(status='PASS',parser_original_instructions=first,consumer_original_instructions=second,
        new_bound_words=source['new_words'],view_linked=True,view_heap_start=0,view_stats_initial_null=True,
        scratch_count=5,consumer_selected_heap=hex(f.x[0]),required=bus.required,
        full_Frame_RAM_ordered_accesses_equal=True,independent_C_persistent_RAM_ordered_accesses_equal=True,
        source_scope=source['declaration_inputs']['lifecycle'],native_committed_policy_known=False,
        native_allocation_completed=False,old_cases_reexecuted=False)
    assert f.x[0]==B+0x7ad5e60
    s.save(out/'checkpoint.json.gz',f,state,dict(check=report,
        LAB='separate initial data-heap/default-kt component ABI; no observed device policy',
        declaration_inputs=source['declaration_inputs'],paused_metaclass_frame=saved['paused_metaclass_frame'],
        software_LAB_keys=saved['software_LAB_keys'],source='source.json',required=bus.required))
    (out/'checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--q',type=Path,required=True)
    parser.add_argument('--kernel',type=Path,default=v.DEFAULT_KERNEL);run(**vars(parser.parse_args()))
