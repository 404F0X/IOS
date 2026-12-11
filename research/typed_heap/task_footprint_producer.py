"""Archived DT -> real tunable callback -> retained task_init diagnostic.

The input tree is an explicit serialized firmware-template component input,
not a recovered boot handoff. Boot-argument override remains strictly absent.
All functions share the retained AVD Bus; no donor runtime state is copied.
"""
import argparse,ast,copy,ctypes as C,json,re,struct,subprocess,textwrap,types
from pathlib import Path
import permanent_zone_init as prior
import policy_startup as policy
import thread_inventory as thread
import startup_log_runtime as log
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from unicorn import Uc
v,s,B=prior.v,prior.s,prior.B
PARENT='typed-kernel-task-producer/checkpoint.json.gz'
SPEC,POLICY=B+0xab24f70,B+0xab9a9b4
ROOT,SIZE,END,INITIALIZED=B+0x7ad53d8,B+0x7ad53e0,B+0x7ad53e8,B+0x7ad53f0
DT,STACK,STACK_END,SP=0x900000,0x860000,0x868000,0x867f00
PUBLISH,PUBLISHED,CALLBACK=B+0x8702f2c,B+0x8702f60,B+0x8730d20
GUARD,CANARY=B+0xab4d000,0x74534b465052494e
RETURN=0x7fff9500


def tree_input(path):
    """Serialize ADT property lengths; preserve every property payload byte."""
    original=path.read_bytes();data=bytearray(original);changes=[];selected=None
    def node(offset,parent):
        nonlocal selected
        start=offset;np,nc=struct.unpack_from('<II',data,offset);offset+=8;properties={}
        for _ in range(np):
            key=bytes(data[offset:offset+32]).split(b'\0')[0].decode()
            length=struct.unpack_from('<I',data,offset+32)[0];size=length&0x7fffffff
            assert offset+36+size<=len(data)
            if size!=length:
                changes.append(dict(offset=hex(offset+32),original=hex(length),serialized=hex(size)))
                struct.pack_into('<I',data,offset+32,size)
            properties[key]=(offset+36,size);offset=(offset+36+size+3)&~3
        nameoff,namelen=properties['name'];name=bytes(data[nameoff:nameoff+namelen]).split(b'\0')[0].decode()
        full=parent+'/'+name
        if full=='/device-tree/defaults':
            prop,length=properties['kern.max_task_pmem'];assert length==4
            selected=dict(node_offset=hex(start),property_offset=hex(prop),length=length,
                raw=original[prop:prop+length].hex(),value=int.from_bytes(original[prop:prop+length],'little'))
        for _ in range(nc):offset=node(offset,full)
        return offset
    assert node(0,'')==len(data) and selected
    return bytes(data),dict(path=str(path),bytes=len(data),selected=selected,length_serialization=changes,
        role='explicit archived firmware-template serialization; native runtime chosen/BootArgs unknown')


def original_function(text,name):
    match=re.search(r'(?m)^'+name+r'\s*\(',text);assert match,name
    begin=text.rfind('\n\n',0,match.start())+2;opening=text.index('{',match.end());depth=1;end=opening+1
    while depth:depth+=(text[end]=='{')-(text[end]=='}');end+=1
    return text[begin:end]


def build(q,kernel,artifacts,out):
    raw,outer,image,fixups=v.image_binding(kernel)
    r77=artifacts/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    lift=artifacts/'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    pure=lift.read_text().replace('elif o.ext==ARM64_EXT_UXTB:',
        "elif o.ext==ARM64_EXT_UXTH:v=f'(uint64_t)(uint16_t)({v})'\n elif o.ext==ARM64_EXT_UXTB:")
    ns=dict(vars(v));exec(compile(ast.Module(body=[n for n in ast.parse(pure).body if isinstance(n,ast.FunctionDef)],type_ignores=[]),str(lift),'exec'),ns)
    old_translate=ns['translate']
    def translate(i):
        if i.mnemonic=='sxtb':
            return ns['target'](i.reg_name(i.operands[0].reg),'(int64_t)(int8_t)('+ns['val'](i,i.operands[1])+')')
        if i.mnemonic=='ldursw':
            assert not i.writeback
            return ns['target'](i.reg_name(i.operands[0].reg),'(int64_t)(int32_t)load(s,'+ns['addr'](i,i.operands[1])+',4)')
        return old_translate(i)
    ns['translate']=translate
    script=(r77/'build.py').read_text();loop=next(n for n in ast.walk(ast.parse(script))if isinstance(n,ast.For)
        and isinstance(n.target,ast.Name)and n.target.id=='i'and isinstance(n.iter,ast.Name)and n.iter.id=='decoded')
    translator=textwrap.dedent(ast.get_source_segment(script,loop));cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
    spans=[('inlined_SecureDTInit_checked_ABI',PUBLISH,PUBLISHED),
        ('retained_task_policy_read',B+0x8058f68,B+0x8058f98),
        ('task_policy_MB_to_bytes_and_max_mem_read',B+0x8059210,B+0x8059224)]
    for name,entry in [('kernel_startup_tunable_dt_init',CALLBACK),('SecureDTLookupEntry',B+0x8700a50),
        ('skipProperties',B+0x8700c70),('SecureDTGetPropertyRegion',B+0x8700d6c),
        ('skipTree',B+0x8700f14),('strcmp',B+0x8125b88),('memcpy',B+0x7fc0a50),
        ('PE_parse_boot_argn_internal',B+0x870136c)]:spans.append((name,*thread.function_bounds(raw,outer,entry)))
    functions=[];lines=[]
    for name,a,z in spans:
        data=bytes(image.raw_byte(a+j)for j in range(z-a));decoded=list(cs.disasm(data,a))
        ctx=dict(vars(v),ns=ns,raw=data,off=0,va=a,decoded=decoded,cases=[],words=[],unsupported=[],calls=set(),emitted=set())
        exec(compile(translator,__file__+':R77','exec'),ctx);assert not ctx['unsupported'],ctx['unsupported']
        lines+=ctx['cases'];functions.append(dict(name=name,entry=hex(a),end=hex(z),words=ctx['words']))
    spec=bytearray(image.raw_byte(SPEC+j)for j in range(48));relocations=[];constants=[]
    for address in sorted(a for a in fixups if SPEC<=a<SPEC+48):
        row=fixups[address];assert not row['auth'];struct.pack_into('<Q',spec,address-SPEC,row['target'])
        relocations.append(dict(address=hex(address),format8=row))
    constants.append(dict(address=hex(SPEC),data=spec.hex(),role='actual compiler DT tunable declaration, format8 rebases'))
    assert struct.unpack_from('<Q',spec,32)[0]==POLICY and struct.unpack_from('<I',spec,40)[0]==4
    assert spec[16]==0 and spec[44]==0
    for address,role in [(struct.unpack_from('<Q',spec,i)[0],'spec string')for i in(0,8,24)]+[(B+0x70afc9f,'FindChild name key')]:
        data=bytearray();j=0
        while image.raw_byte(address+j):data.append(image.raw_byte(address+j));j+=1
        constants.append(dict(address=hex(address),data=(data+b'\0').hex(),role=role))
    source=dict(parent=PARENT,kernel=str(kernel),functions=functions,constant_ranges=constants,spec_relocations=relocations,
        compiler_record=hex(B+0xac70680),spec=hex(SPEC),policy=hex(POLICY),
        component_ABI='same retained AVD Bus, independent archived-DT initialization/callback; pending task diagnostic',
        stack_guard_ABI=dict(address=hex(GUARD),value=hex(CANARY),source='explicit software canary, not native boot guard'),
        bootarg_override_supplied=False,native_committed_policy_known=False,other_Bus_RAM_imported=False,
        public_sources=['pexpert/gen/device_tree.c:68-246,330-378,478-529','osfmk/kern/startup.c:301-345','osfmk/kern/task.c:1023-1070'])
    directory=out/'map';directory.mkdir(exist_ok=True)
    for name in('map.c','map.h'):(directory/name).write_bytes((r77/name).read_bytes())
    (directory/'map.c').write_text((directory/'map.c').read_text().replace('step==100000','step==1000000'))
    (directory/'lifted.inc').write_text('\n'.join(lines)+'\n')
    (directory/'source-receipt.json').write_text(json.dumps(dict(functions=functions),indent=2)+'\n')
    (out/'source.json').write_text(json.dumps(source,indent=2)+'\n')
    (out/'target.asm').write_text('\n'.join(' '.join(w)for f in functions for w in f['words'])+'\n')
    subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(directory/'map.so'),str(directory/'map.c')],check=True)
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(out/'readable.so'),str(Path(__file__).with_suffix('.c'))],check=True)
    root=artifacts/'sources/xnu-xnu-10063.141.1';dt=(root/'pexpert/gen/device_tree.c').read_text()
    names=['assert_in_dt_region','assert_prop_in_dt_region','next_prop_region','skipProperties','skipTree',
        'GetFirstChild','GetNextChild','GetNextComponent','FindChild','SecureDTInit','SecureDTLookupEntry',
        'SecureDTGetPropertyInternal','SecureDTGetProperty']
    public=(out/'public-reference.c')
    header=Path(__file__).with_suffix('.c').read_text().split('/* PUBLIC_REFERENCE_PREAMBLE */',1)[1].rsplit('#endif',1)[0]
    callback=policy.function_text((root/'osfmk/kern/startup.c').read_text(),'kernel_startup_tunable_dt_init')
    public.write_text(dt[:dt.index('*/')+2]+'\n'+header+'\n'+'\n\n'.join(original_function(dt,n)for n in names)+'\n'+callback+r'''
int public_policy_prefix(void *tree, size_t size, uint32_t *result, uint64_t *offsets) {
 DTEntry base;const void *data;unsigned width;
 SecureDTInit(tree,size);
 if(SecureDTLookupEntry(NULL,"/defaults",&base)!=kSuccess)return -1;
 if(SecureDTGetProperty(base,"kern.max_task_pmem",&data,&width)!=kSuccess)return -2;
 offsets[0]=(uintptr_t)base-(uintptr_t)tree;offsets[1]=(uintptr_t)data-(uintptr_t)tree;offsets[2]=width;
 struct startup_tunable_dt_spec spec={"/defaults","kern.max_task_pmem",false,"max_task_pmem",result,4,false};
 *result=0xa5a5a5a5;
 if(!setjmp(override_boundary))kernel_startup_tunable_dt_init(&spec);
 return *result==0xa5a5a5a5 ? -3 : 1;
}
''')
    subprocess.run(['cc','-shared','-fPIC','-O1','-Wall','-Wextra','-o',str(out/'public-reference.so'),str(public)],check=True)
    return source


def restore_checkpoint(q,path=None):
    """Recover recipient Bus, pending callback/task/AVD Frames and ABI sources."""
    out=q/'typed-task-footprint';source=json.loads((out/'source.json').read_text())
    artifacts=Path(__file__).resolve().parents[3]/'recovered-artifacts';abi=s.load_abi(artifacts)
    saved,restored,frame=policy.restore(path or out/'checkpoint.json.gz',source,abi)
    state=log.State(memory=restored.memory,proofs=restored.proofs,trace=restored.trace,source=source)
    state.output_extents=tuple((int(row['address'],16),int(row['end'],16))for row in saved['output_extents'])
    return saved,state,frame,abi


def run(q,kernel=v.DEFAULT_KERNEL):
    out=q/'typed-task-footprint';out.mkdir(exist_ok=True);assert not(out/'checks.json').exists(),'new input already passed'
    artifacts=Path(__file__).resolve().parents[3]/'recovered-artifacts';source=build(q,kernel,artifacts,out)
    abi=s.load_abi(artifacts);saved,restored,pending=policy.restore(q/PARENT,source,abi)
    assert pending.pc==B+0x8058f68 and pending.error==1
    state=log.State(memory=restored.memory,proofs=restored.proofs,trace=[],source=source)
    parent_memory=dict(state.memory)
    tree,tree_source=tree_input(artifacts/'firmware/DeviceTree.j717ap.im4p.payload')
    source['archived_DT_input']=tree_source;(out/'source.json').write_text(json.dumps(source,indent=2)+'\n')
    assert not any(DT<=a<DT+len(tree)or STACK<=a<STACK_END for a in state.memory)
    state.memory.update((DT+j,b)for j,b in enumerate(tree))
    assert not any(GUARD+j in state.memory for j in range(8));v.put(state,GUARD,8,CANARY)
    state.output_extents=((STACK,STACK_END),(ROOT,INITIALIZED+4),(POLICY,POLICY+4),(B+0xab56968,B+0xab56970))
    keys={k:tuple(int(x,16)for x in pair)for k,pair in saved['software_LAB_keys'].items()}
    words=[w for f in source['functions']for w in f['words']];code={int(w[0],16):bytes.fromhex(w[1])for w in words}
    sites={int(w[0],16):(int.from_bytes(bytes.fromhex(w[1]),'little'),w[2])for w in words if w[2]in('pacibsp','retab','autibsp','pacia','blraa','mrs')}
    def engine(*args,**kwargs):
        machine=Uc(*args,**kwargs);native_map=machine.mem_map;mapped=set()
        constants={page for row in source['constant_ranges']for page in range(int(row['address'],16)&~4095,
            (int(row['address'],16)+len(bytes.fromhex(row['data']))+4095)&~4095,4096)}
        outputs={page for lo,hi in state.output_extents for page in range(lo&~4095,(hi+4095)&~4095,4096)}
        def pages(address,size,*args,**kwargs):
            for page in set(range(address,address+size,4096))|constants|outputs:
                if page not in mapped:native_map(page,4096,*args,**kwargs);mapped.add(page)
        machine.mem_map=pages;return machine
    oracle=types.FunctionType(policy.original.__code__,dict(policy.original.__globals__,s=types.SimpleNamespace(Bus=prior.SerialBus),
        Uc=engine,Architecture=lambda st,si,ke:prior.Architecture(st,si,ke,{})))
    inherited={k:x for k,x in saved.items()if k not in('frame','memory','proofs','trace','initial_frame','check','output_extents','parent_checkpoint','source')}
    inherited.update(parent_checkpoint=PARENT,pending_task_init_frame=s.snapshot(pending),
        output_extents=[dict(address=hex(a),end=hex(z))for a,z in state.output_extents],source=str(out/'source.json'),
        archived_DT_input=tree_source,stack_guard_ABI=source['stack_guard_ABI'],native_committed_policy_known=False)
    rows=[]
    def newframe(entry):
        frame=abi.Frame.from_buffer_copy(bytes(pending));frame.pc=entry;frame.sp=SP;frame.x[30]=RETURN;frame.error=frame.detail=0
        return frame
    def phase(name,frame,boundary,metadata=None):
        nonlocal state
        state.trace=[];initial=copy.deepcopy(state),abi.Frame.from_buffer_copy(bytes(frame))
        completed=out/(name+'.json.gz')
        if completed.exists():
            done,reloaded,frame=policy.restore(completed,source,abi);assert done['check']['status']=='PASS'
            state=log.State(memory=reloaded.memory,proofs=reloaded.proofs,trace=reloaded.trace,source=source);state.output_extents=initial[0].output_extents
            rows.append(done['check']);return frame,done['check']['required'],initial
        target=out/(name+'-target.json.gz')
        if target.exists():
            done,reloaded,frame=policy.restore(target,source,abi)
            state=log.State(memory=reloaded.memory,proofs=reloaded.proofs,trace=reloaded.trace,source=source);state.output_extents=initial[0].output_extents
            required=done['required']
        else:
            frame.error=frame.detail=0;bus=prior.SerialBus(state);arch=prior.Architecture(state,sites,keys,{})
            abi.Native(bus,arch,frame,out/'map/map.so').run(boundary);required=bus.required or arch.required
            s.save(target,frame,state,dict(inherited,check=dict(status='TARGET_EXECUTED'),required=required,initial_frame=s.snapshot(initial[1]),**(metadata or {})))
        count=oracle(initial,code,sites,frame,state,keys)
        row=dict(name=name,status='PASS',new_original_instructions=count,stop=hex(frame.pc),required=required,
            full_Frame_RAM_ordered_byte_accesses_equal=True)
        s.save(out/(name+'.json.gz'),frame,state,dict(inherited,check=row,**(metadata or {})));rows.append(row)
        return frame,required,initial
    publisher=newframe(PUBLISH);publisher.x[8]=DT;publisher.x[9]=len(tree)
    publisher,required,_=phase('actual-inline-DT-publisher',publisher,PUBLISHED)
    assert required is None and not publisher.error
    assert int.from_bytes(bytes(state.memory[ROOT+j]for j in range(8)),'little')==DT
    callback=newframe(CALLBACK);callback.x[0]=SPEC
    callback,required,_=phase('actual-DT-policy-before-bootarg',callback,RETURN)
    if callback.pc==B+0x8730df0:
        # Reuse the already checked DT traversal prefix. The inherited lift
        # selected eight bytes for LDURSW; its original word consumes four.
        # The failed instruction never retired, so correct its local decoder
        # and resume this exact Frame rather than rerunning the tree walk.
        rows[-1]['boundary_classification']='VALID_PREFIX_BEFORE_UNRETIRED_LDURSW; old missing-width8 is a lift diagnostic'
        callback.error=callback.detail=0
        callback,required,_=phase('correct-width-DT-policy-to-bootarg',callback,RETURN)
    assert required==dict(kind='memory',pc=B+0x8730e18,address=B+0x7ad5568,width=8,first_missing=B+0x7ad5568),required
    value=int.from_bytes(bytes(state.memory[POLICY+j]for j in range(4)),'little')
    assert value==tree_source['selected']['value']==5120
    original=C.CDLL(str(out/'public-reference.so'));original.public_policy_prefix.argtypes=[C.c_void_p,C.c_size_t,C.POINTER(C.c_uint32),C.POINTER(C.c_uint64)]
    host_tree=C.create_string_buffer(tree);host_value=C.c_uint32();offsets=(C.c_uint64*3)()
    assert original.public_policy_prefix(host_tree,len(tree),C.byref(host_value),offsets)==1
    assert host_value.value==value and list(offsets)==[int(tree_source['selected']['node_offset'],16),int(tree_source['selected']['property_offset'],16),4]
    callback_frame=s.snapshot(callback)
    # The enclosing task_init was already an independent function diagnostic.
    # Its continuation consumes this Bus's actual DT-stage store. The callback
    # remains paused and no native boot-policy commit/order is asserted.
    task=abi.Frame.from_buffer_copy(bytes(pending));task.error=task.detail=0
    reference=copy.deepcopy(state);reference.trace=[]
    task,required,initial=phase('retained-task-consumes-DT-stage',task,RETURN,dict(pending_footprint_callback_frame=callback_frame,
        task_resume_ABI='dependency diagnostic with actual DT-stage value; bootarg override unresolved'))
    expected=dict(kind='memory',pc=B+0x8059220,address=B+0xaba2ac0,width=8,first_missing=B+0xaba2ac0)
    assert required==expected and task.pc==B+0x8059220,required
    footprint=int.from_bytes(bytes(state.memory[B+0xab56968+j]for j in range(8)),'little');assert footprint==value*1024*1024
    failures=[]
    @s.READ
    def read(ctx,pc,a,n,result):
        try:result[0]=reference.load(a,n,pc);return 1
        except s.NeedInput as ex:failures.append(ex.detail);return 0
    @s.WRITE
    def write(ctx,pc,a,n,x):reference.store(a,n,x,pc);return 1
    lib=C.CDLL(str(out/'readable.so'));lib.task_footprint_after_DT.argtypes=[C.POINTER(v.Environment)]
    assert lib.task_footprint_after_DT(C.byref(v.Environment(None,read,write)))==0 and failures==[expected]
    assert reference.memory==state.memory and policy.check.ordered_bytes(reference.trace)==policy.check.ordered_bytes(state.trace)
    assert all(state.memory[a]==x for a,x in parent_memory.items())
    report=dict(status='PASS',paths=rows,new_original_instructions=sum(r['new_original_instructions']for r in rows),
        archived_DT_policy_mb=value,DT_value_offset=tree_source['selected']['property_offset'],
        original_public_DT_lookup_callback_equal=True,DT_policy_written_by_target=True,
        task_consumed_same_Bus_DT_store=True,max_task_footprint_bytes=footprint,
        independent_C_task_RAM_ordered_accesses_equal=True,native_committed_policy_known=False,
        pending_bootarg_override=dict(pc=hex(B+0x8730e18),missing='PE_state.bootArgs@K+7ad5568'),
        next_task_dependency=expected,original_pending_AVD_and_task_stack_preserved=True,
        other_Bus_RAM_imported=False,old6_or_AVD37_inputs_reexecuted=False)
    s.save(out/'checkpoint.json.gz',task,state,dict(inherited,check=report,pending_footprint_callback_frame=callback_frame,
        task_resume_ABI='dependency diagnostic with actual DT-stage value; bootarg override unresolved'))
    (out/'checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--q',type=Path,required=True)
    parser.add_argument('--kernel',type=Path,default=v.DEFAULT_KERNEL);run(**vars(parser.parse_args()))
