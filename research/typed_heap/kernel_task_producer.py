"""Bind native kernel_task production and its strict AVD-Bus entry prefix.

task_init is a new explicit function-component ABI on the retained AVD Bus.
It is a dependency diagnostic, not the completion of prior boot subsystems.
No policy default, zone, kernel_map, allocation or task object is supplied.
"""
import argparse,ast,copy,ctypes as C,json,struct,subprocess,sys,textwrap,types
from pathlib import Path
import permanent_zone_init as prior
import policy_startup as policy
from locate import macho
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from unicorn import Uc
v,s,B=prior.v,prior.s,prior.B
ENTRY,READ,END=B+0x8058f50,B+0x8058f68,B+0x805927c
TASK,POLICY=B+0x7ad2790,B+0xab9a9b4
STACK,STACK_END,SP,RETURN=0x850000,0x858000,0x857f00,0x7fff9400
PARENT='avd-community-provider-mapping/descriptor-map-entry.json'

def build(q,kernel,artifacts,out):
    raw,outer,image,fixups=v.image_binding(kernel)
    cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
    data=bytes(image.raw_byte(ENTRY+j)for j in range(END-ENTRY))
    decoded=list(cs.disasm(data,ENTRY));assert len(decoded)*4==len(data)
    body=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str]for i in decoded]
    # These seven words include the actual strict missing read. Later task_init
    # words are preserved as target evidence, not represented as executed code.
    prefix=[i for i in decoded if i.address<=READ]
    r77=artifacts/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    lift=artifacts/'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    ns=dict(vars(v));exec(compile(ast.Module(body=[n for n in ast.parse(lift.read_text()).body if isinstance(n,ast.FunctionDef)],type_ignores=[]),str(lift),'exec'),ns)
    script=(r77/'build.py').read_text();loop=next(n for n in ast.walk(ast.parse(script))if isinstance(n,ast.For)and isinstance(n.target,ast.Name)and n.target.id=='i'and isinstance(n.iter,ast.Name)and n.iter.id=='decoded')
    translator=textwrap.dedent(ast.get_source_segment(script,loop))
    ctx=dict(vars(v),ns=ns,raw=data,off=0,va=ENTRY,decoded=prefix,cases=[],words=[],unsupported=[],calls=set(),emitted=set())
    exec(compile(translator,__file__+':R77','exec'),ctx);assert not ctx['unsupported'],ctx['unsupported']
    offset=next(e['file_offset']for e in outer['entries']if e['id']=='com.apple.kernel');inner=macho(raw,offset)
    callers=[]
    for section in inner['sections']:
        if not section.get('executable'):continue
        data=raw[section['file_offset']:section['file_offset']+section['size']]
        for index,(word,)in enumerate(struct.iter_unpack('<I',data[:len(data)//4*4])):
            if word&0x7c000000!=0x14000000:continue
            immediate=word&0x3ffffff;immediate-=1<<26 if immediate&(1<<25)else 0
            pc=section['va']+4*index
            if pc+4*immediate==ENTRY:
                a,z=pc-32,pc+12;near=bytes(image.raw_byte(a+j)for j in range(z-a))
                callers.append(dict(pc=hex(pc),instructions=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str]for i in cs.disasm(near,a)]))
    dt_spec=None
    for record in range(B+0xac6f258,B+0xac7f728,24):
        callback=fixups.get(record+8);argument=fixups.get(record+16)
        if not callback or callback['target']!=B+0x8730d20 or not argument:continue
        spec=argument['target'];variable=fixups.get(spec+0x20)
        if not variable or variable['target']!=POLICY:continue
        strings={}
        for field,name in[(0,'dt_base'),(8,'dt_name'),(0x18,'boot_arg_name')]:
            target=fixups[spec+field]['target'];text=bytearray();j=0
            while image.raw_byte(target+j):text.append(image.raw_byte(target+j));j+=1
            strings[name]=dict(address=hex(target),text=text.decode())
        dt_spec=dict(original_record=hex(record),spec=hex(spec),callback=callback,variable=variable,**strings)
    assert dt_spec
    source=dict(kernel=str(kernel),parent=PARENT,functions=[dict(name='task_init_strict_entry_prefix',entry=hex(ENTRY),end=hex(READ+4),words=ctx['words'])],
        full_task_init_static_evidence=dict(entry=hex(ENTRY),end=hex(END),words=body),native_callers=callers,
        policy_producer=dt_spec,public_sources=['osfmk/kern/task.c:1023-1169','bsd/kern/kern_proc.c:1578-1580','osfmk/kern/startup.c:493-537'],
        native_chain=[dict(pc=hex(B+pc),role=role)for pc,role in[
            (0x8058f68,'read committed max_task_footprint_mb policy'),(0x80590e0,'read proc_struct_size'),
            (0x80590fc,'write rounded proc_struct_size'),(0x8059108,'write task_struct_size=0x660'),
            (0x8059114,'write proc_and_task_size'),(0x8059130,'zone_create_ext proc_task, id24, flags0x02000001'),
            (0x8059138,'publish proc_task_zone@7a7a1b0'),(0x8059148,'zalloc_flags via actual zone self/stats, flags4'),
            (0x8059150,'publish kernproc@7ad6100'),(0x8059154,'load rounded proc_struct_size'),
            (0x8059160,'publish kernel_task@7ad2790 = kernproc+proc_struct_size'),
            (0x8059190,'task_create_internal using the actual allocated task pointer'),
            (0x805919c,'ipc_task_enable'),(0x80591e8,'read kernel_map@7ad2798'),
            (0x80591f8,'PACDA real map using task+0x28 and diversity0x5ef8'),
            (0x80591fc,'write authenticated kernel_task->map')]],
        component_ABI='DEPENDENCY_DIAGNOSTIC_TASK_INIT_FUNCTION_ON_RETAINED_AVD_BUS',
        completed_boot_predecessors=False,policy_defaults_admitted=False,other_Bus_RAM_imported=False)
    directory=out/'map';directory.mkdir(exist_ok=True)
    for name in('map.c','map.h'):(directory/name).write_bytes((r77/name).read_bytes())
    (directory/'lifted.inc').write_text('\n'.join(ctx['cases'])+'\n')
    (directory/'source-receipt.json').write_text(json.dumps(dict(functions=source['functions']),indent=2)+'\n')
    (out/'source.json').write_text(json.dumps(source,indent=2)+'\n')
    (out/'task-init-target.asm').write_text('\n'.join(' '.join(w)for w in body)+'\n')
    subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(directory/'map.so'),str(directory/'map.c')],check=True)
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(out/'readable.so'),str(Path(__file__).with_suffix('.c'))],check=True)
    return source

def run(q,kernel=v.DEFAULT_KERNEL):
    out=q/'typed-kernel-task-producer';out.mkdir(exist_ok=True)
    assert not(out/'checks.json').exists(),'saved new task_init input already exists'
    artifacts=Path(__file__).resolve().parents[3]/'recovered-artifacts';source=build(q,kernel,artifacts,out)
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'avd'))
    import community_irq_copy as avd_copy
    import community_packet as avd_packet
    saved=json.loads((q/PARENT).read_text());pending=copy.deepcopy(saved['frame'])
    assert pending['pc']==B+0x865e3b8
    abi=s.load_abi(artifacts)
    state=prior.State(memory={r['address']:r['value']for r in saved['memory']},proofs=[],trace=[],source=source)
    state.output_extents=((STACK,STACK_END),)
    assert not any(POLICY+j in state.memory for j in range(4))
    assert not any(TASK+j in state.memory for j in range(8))
    assert not any(STACK<=a<STACK_END for a in state.memory)
    frame=abi.Frame();frame.x[:]=pending['x'];frame.x[30]=RETURN;frame.pc=ENTRY;frame.sp=SP;frame.nzcv=(pending['nzcv']>>28)&15
    for j,value in enumerate(pending['q']):C.memmove(C.addressof(frame.q[j]),value.to_bytes(16,'little'),16)
    keys=dict(IB=avd_copy.IB,DA=avd_copy.DA,IA=avd_packet.IA)
    words=source['functions'][0]['words'];code={int(w[0],16):bytes.fromhex(w[1])for w in words}
    sites={int(w[0],16):(int.from_bytes(bytes.fromhex(w[1]),'little'),w[2])for w in words if w[2]=='pacibsp'}
    initial=(copy.deepcopy(state),abi.Frame.from_buffer_copy(bytes(frame)))
    bus=prior.SerialBus(state);arch=prior.Architecture(state,sites,keys,{})
    abi.Native(bus,arch,frame,out/'map/map.so').run(RETURN)
    required=bus.required or arch.required
    expected=dict(kind='memory',pc=READ,address=POLICY,width=4,first_missing=POLICY)
    assert required==expected and frame.error==1 and frame.pc==READ
    # Only the real target stack stores gain bytes. The oracle maps the page
    # but still obtains every load/store value through the same strict Bus.
    def engine(*args,**kwargs):
        machine=Uc(*args,**kwargs);native_map=machine.mem_map;mapped=set()
        def pages(address,size,*args,**kwargs):
            for page in set(range(address,address+size,4096))|{(SP-0x1000)&~4095,SP&~4095}:
                if page not in mapped:native_map(page,4096,*args,**kwargs);mapped.add(page)
        machine.mem_map=pages;return machine
    raw=types.FunctionType(policy.original.__code__,dict(policy.original.__globals__,s=types.SimpleNamespace(Bus=prior.SerialBus),Uc=engine,
        Architecture=lambda st,si,ke:prior.Architecture(st,si,ke,{})))
    count=raw(initial,code,sites,frame,state,keys);assert count==6
    failures=[]
    @s.READ
    def read(ctx,pc,address,width,value):
        try:value[0]=state.load(address,width,pc);return 1
        except s.NeedInput as ex:failures.append(ex.detail);return 0
    @s.WRITE
    def write(ctx,pc,address,width,value):raise AssertionError('entry policy C has no store')
    lib=C.CDLL(str(out/'readable.so'));lib.kernel_task_entry_policy.argtypes=[C.POINTER(v.Environment)]
    env=v.Environment(None,read,write);assert lib.kernel_task_entry_policy(C.byref(env))==0 and failures==[expected]
    original_memory={r['address']:r['value']for r in saved['memory']}
    assert all(state.memory[a]==value for a,value in original_memory.items())
    assert all(STACK<=a<STACK_END for a in state.memory.keys()-original_memory.keys())
    assert pending==saved['frame']
    report=dict(status='PASS',new_original_instructions=count,first_missing_instruction_not_retired=True,
        strict_dependency=expected,full_Frame_RAM_ordered_accesses_equal=True,independent_C_exact_policy_read_equal=True,
        native_kernel_task_writer=hex(B+0x8059160),kernel_task_published=False,kernel_task_map_published=False,
        pending_AVD_frame_preserved=True,dependency_diagnostic=True,complete_startup_order_executed=False,
        old_AVD_or_typed_or_VM_inputs_reexecuted=False,other_Bus_RAM_imported=False)
    profile={name:[hex(x)for x in pair]for name,pair in keys.items()}
    metadata=dict(check=report,parent_checkpoint=PARENT,pending_AVD_map_frame=pending,
        pending_AVD_provider_frames=json.loads((q/'avd-community-provider-mapping/pending-provider-frames.json').read_text()),
        software_LAB_keys=profile,registers={},output_extents=[dict(address=hex(STACK),end=hex(STACK_END))],
        lifecycle=source['component_ABI'],initial_frame=s.snapshot(initial[1]),source=str(out/'source.json'))
    s.save(out/'checkpoint.json.gz',frame,state,metadata)
    (out/'checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2))

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--q',type=Path,required=True)
    parser.add_argument('--kernel',type=Path,default=v.DEFAULT_KERNEL);run(**vars(parser.parse_args()))
