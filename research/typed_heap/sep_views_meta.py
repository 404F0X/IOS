"""Consume own produced view flags through the real ASC static MetaClass ctor."""
import argparse,ast,copy,ctypes as C,gzip,json,subprocess,textwrap
from pathlib import Path
import sep_views as v
import sep_views_check as prior
import constructor as ctor
import constructor_target as target
import constructor_check as raw
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
s=v.s;B=v.B

def build(q,kernel,artifacts):
    out=q/'sep-typed-views-meta';out.mkdir(exist_ok=True)
    _,_,image,_=target.image_binding(kernel)
    old=q/'sep-asc-constructor/map';receipt=json.loads((old/'source-receipt.json').read_text())
    lift=artifacts/'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    ns=dict(vars(v));tree=ast.parse(lift.read_text())
    exec(compile(ast.Module(body=[n for n in tree.body if isinstance(n,ast.FunctionDef)],type_ignores=[]),str(lift),'exec'),ns)
    r77=artifacts/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    script=(r77/'build.py').read_text()
    loop=next(n for n in ast.walk(ast.parse(script))if isinstance(n,ast.For)and isinstance(n.target,ast.Name)
              and n.target.id=='i'and isinstance(n.iter,ast.Name)and n.iter.id=='decoded')
    translator=textwrap.dedent(ast.get_source_segment(script,loop))
    cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
    new_cases=[];new_functions=[]
    for name,a,z in [('OSMetaClass_flags_to_kalloc',B+0x857D8C0,B+0x857D8D4),
                     ('kalloc_type_impl_external_zone_load',B+0x8027108,B+0x8027120)]:
        data=bytes(image.raw_byte(a+j)for j in range(z-a))
        context=dict(vars(v),ns=ns,raw=data,off=0,va=a,decoded=list(cs.disasm(data,a)),
                     cases=[],words=[],unsupported=[],calls=set(),emitted=set())
        exec(compile(translator,__file__+':R77','exec'),context)
        assert not context['unsupported'],context['unsupported']
        new_cases+=context['cases'];new_functions.append(dict(name=name,entry=hex(a),end=hex(z),words=context['words']))
    functions=receipt['functions']+new_functions
    addresses=[int(w[0],16)for f in functions for w in f['words']];assert len(addresses)==len(set(addresses))
    # BSS is a new static object's explicit initial lifecycle storage, not
    # previously running object bytes taken from another execution.
    initial=bytes(image.raw_byte(target.META+j)for j in range(0x28));assert initial==bytes(0x28)
    source=dict(functions=functions,new_bound_words=11,retained_constructor_words=159,
        parent_checkpoint='sep-typed-views/parse-7b1bc68.json.gz',
        new_storage=dict(address=hex(target.META),width=0x28,value=initial.hex(),kind='initial static BSS ABI'),
        consumed_produced_field=hex(B+0x7AE47C8),zone_or_allocator_return_injected=False)
    directory=out/'map';directory.mkdir(exist_ok=True)
    (directory/'lifted.inc').write_text((old/'lifted.inc').read_text()+'\n'+'\n'.join(new_cases)+'\n')
    for name in('map.c','map.h'):(directory/name).write_bytes((old/name).read_bytes())
    (directory/'source-receipt.json').write_text(json.dumps(source,indent=2)+'\n')
    (out/'source.json').write_text(json.dumps(source,indent=2)+'\n')
    subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(directory/'map.so'),str(directory/'map.c')],check=True)
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(out/'meta.so'),
                    str(Path(__file__).with_suffix('.c'))],check=True)
    return out,source

def check(q,kernel=v.DEFAULT_KERNEL):
    artifacts=Path(__file__).resolve().parents[3]/'recovered-artifacts'
    assert not(q/'sep-typed-views-meta/checks.json').exists(),'own new result already saved'
    out,source=build(q,kernel,artifacts);abi=s.load_abi(artifacts)
    saved,state=prior.restore(q/'sep-typed-views/parse-7b1bc68.json.gz',source,abi)
    assert saved['check']['status']=='PASS'
    before_view={a:state.memory[a]for a in state.memory if any(p<=a<p+64 for p,*_ in v.VIEWS)}
    assert not any(target.META+j in state.memory for j in range(0x28))
    state.memory.update((target.META+j,0)for j in range(0x28))
    state.memory.update((raw.STACK+j,0xCC)for j in range(raw.STACK_SIZE))
    frame=abi.Frame();frame.x[:]=[0xABCD000000000000+j for j in range(31)]
    frame.x[0]=target.META;frame.x[30]=raw.RETURN;frame.pc=target.STATIC;frame.sp=raw.SP;frame.nzcv=9
    C.memset(C.addressof(frame.q),0xBC,C.sizeof(frame.q))
    initial=(copy.deepcopy(state),abi.Frame.from_buffer_copy(bytes(frame)));reference=copy.deepcopy(state)
    words=[w for f in source['functions']for w in f['words']]
    code={int(w[0],16):bytes.fromhex(w[1])for w in words}
    sites={int(w[0],16):(int.from_bytes(bytes.fromhex(w[1]),'little'),w[2])for w in words if w[2]in('pacibsp','pacda','retab')}
    bus=ctor.Bus(state);arch=ctor.Architecture(state,sites,ctor.LAB_KEYS)
    machine=abi.Native(bus,arch,frame,out/'map/map.so');machine.run(raw.RETURN)
    assert frame.error==1 and frame.pc==B+0x802711C
    assert bus.required['address']==B+0x7AE47A0
    s.save(out/'checkpoint.json.gz',frame,state,dict(initial_frame=s.snapshot(initial[1]),required=bus.required,
        LAB='same fresh typed-view Bus plus initial static MetaClass BSS ABI',source='source.json',
        software_LAB_keys={k:list(map(hex,v))for k,v in ctor.LAB_KEYS.items()},architecture_events=arch.events))
    count=raw.original(initial,sites,code,frame,state)
    result=ctor.readable(reference,sites,target.STATIC,target.META,out/'meta.so')
    assert result['status']==0 and result['required']==bus.required
    assert{a:b for a,b in reference.memory.items()if not raw.STACK<=a<raw.STACK+raw.STACK_SIZE}=={a:b for a,b in state.memory.items()if not raw.STACK<=a<raw.STACK+raw.STACK_SIZE}
    def accesses(st):return[r for r in st.trace if not raw.STACK<=r['address']<raw.STACK+raw.STACK_SIZE]
    assert accesses(reference)==accesses(state)
    assert result['architecture_events']==[r for r in arch.events if r['operation']=='pacda']
    assert all(state.memory[a]==b for a,b in before_view.items())
    assert frame.x[0]==B+0x7AE47A0 and frame.x[1]==0x8004
    report=dict(status='PASS',new_original_instructions=count,new_bound_words=11,
        same_Bus_produced_flags_consumed=True,flags=hex(0x8064),allocator_arguments=dict(view=hex(frame.x[0]),flags=hex(frame.x[1])),
        required=bus.required,stop=hex(frame.pc),whole_Frame_RAM_ordered_accesses_equal=True,
        independent_C_persistent_RAM_ordered_accesses_vptr_PAC_equal=True,
        previous_DLUT_or_parser_inputs_reexecuted=False,allocation_or_metaclass_completed=False,
        next='actual fixed-view zone/stats assignment lifecycle')
    (out/'checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2))
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--q',type=Path,required=True)
    p.add_argument('--kernel',type=Path,default=v.DEFAULT_KERNEL);check(**vars(p.parse_args()))
