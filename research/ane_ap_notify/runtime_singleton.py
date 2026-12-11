"""Continue the real factory in an explicitly new cold-class lifecycle.

The native runtime-queue checkpoint is retained. Only proven S_ZEROFILL
class guard bytes may be admitted as cold inputs; pointers and inventories
must be written by their actual producers on this same Bus.
"""
import argparse,ctypes as C,inspect,json,os,struct
from pathlib import Path
import runtime_queue as queue
import runtime_heap_boot as heap
import patchbay_guard as patch
import nid_producer as nid

STACK,SP,RETURN=0x7b000000,0x7b00ff00,0x7b010000
WINDOWS=((0x85698,0x8579c),(0x84c9c,0x84d50),(0x84df0,0x850e4),
    (0x86f48,0x86ff8),(0x87088,0x870c4),(0x87a28,0x87a5c),
    (0x4278,0x42a0),(0x8734,0x87b4),(0x7b84,0x7bd8),
    (0x1cb34,0x1cf40),(0x323c4,0x3273c),(0x32e04,0x3305c),(0x4c54,0x4c64),(0xbc60,0xbc80),
    (0x2cf5c,0x2cf6c),(0x3b6fc,0x3b724),(0x2b820,0x2b96c),
    (0x3b590,0x3b5a8),(0x3b468,0x3b46c),(0x9595c,0x95968),(0x95cf8,0x95d0c),(0x95d2c,0x95d3c),
    (0x3b29c,0x3b2c4),(0x96798,0x96804),(0x95e00,0x95e20))


def image_sections(raw):
    offset=32;out=[]
    for _ in range(struct.unpack_from('<I',raw,16)[0]):
        command,size=struct.unpack_from('<II',raw,offset)
        if command==0x19:
            for n in range(struct.unpack_from('<I',raw,offset+64)[0]):
                name,segment,address,length,fileoff,align,rel,nrel,flags,_,_,_=struct.unpack_from('<16s16s2Q8I',raw,offset+72+n*80)
                out.append(dict(name=name.rstrip(b'\0').decode(),segment=segment.rstrip(b'\0').decode(),
                    address=hex(address),size=hex(length),fileoff=fileoff,flags=hex(flags)))
        offset+=size
    return out


def build(payload,artifacts,base_map,out):
    from ane_inspect import macho
    from ipc_buffer_validation import read_va
    from capstone import Cs,CS_ARCH_ARM64
    from program_variant_build import builder
    raw=payload.read_bytes();parsed=macho(raw);cs=Cs(CS_ARCH_ARM64,0)
    words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str]for a,z in WINDOWS
        for i in cs.disasm(read_va(raw,parsed['segments'],a,z-a),a)]
    source=inspect.getsource(builder.build)
    source=source.replace("previous = json.loads((base_directory / 'source-receipt.json').read_text())", "previous = {'functions': [], 'unresolved_direct_destinations': []}")
    source=source.replace("(base_directory / 'lifted.inc').read_text()", "''")
    source=source.replace("if instruction.mnemonic == 'prfm':", """if instruction.mnemonic == 'movi' and op in ('v0.2d, #0000000000000000','v1.2d, #0000000000000000','v0.2d, #0xffffffffffffffff'):
                register=int(op[1]);byte=255 if 'ffffffff' in op else 0
                body=f'memset(s->q[{register}],{byte},16);break;'
            elif instruction.mnemonic == 'dup' and op == 'v0.2d, x8':
                body='memcpy(s->q[0],&s->x[8],8);memcpy(s->q[0]+8,&s->x[8],8);break;'
            elif instruction.mnemonic == 'at' and op == 's1e1r, x8':
                body='archop(s,0xd5087808U,s->x[8],0);break;'
            elif instruction.mnemonic == 'prfm':""")
    bound={int(w[0],16):bytes.fromhex(w[1])for w in words}
    def read_code(raw,segments,address,size):return b''.join(bound[a]for a in range(address,address+size,4))
    ns=dict(builder.__dict__,read_va=read_code,WINDOWS=WINDOWS)
    exec(compile(source,__file__+':existing-builder','exec'),ns);ns['build'](payload,artifacts,base_map,out/'map')
    import subprocess
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(out/'reference.so'),
        str(Path(__file__).with_suffix('.c'))],check=True)
    section=next(s for s in image_sections(raw)if int(s['address'],16)<=0x5096d8<int(s['address'],16)+int(s['size'],16))
    assert int(section['flags'],16)&255==1
    assert int(section['address'],16)<=0x5088c8
    receipt=dict(words=words,cold_section=section,
        guard=dict(address='0x5096d8',reader='85698 LDRB',condition='856a0 TBNZ bit0',
            writer='856a4 MOV1;856a8 STRB',initial_value=0,
            source='S_ZEROFILL initial value for explicit new COLD_CLASS_FIRST_USE component lifecycle'),
        pool_initializer=dict(entry='0x84c9c',guard='0x5088c8',slots='5088d8..5096d8',
            actual_pointer_writer='84d14 writes 5088d0 from86f48 result',actual_done_writer='84d38'),
        configuration_boot_caller=dict(entry='0x4278',words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str]
            for i in cs.disasm(read_va(raw,parsed['segments'],0x4278,0x42a0-0x4278),0x4278)],
            native_entry_count=64,table_initialization='1cc40 allocates count*4,1cc54 clears actual table',
            getter_index=48,future_table_zero_fill_byte=0,later_updates_pending=True),
        native_live_class_flag_known=False,old3898_428_inputs_reexecuted=False)
    (out/'source.json').write_text(json.dumps(receipt,indent=2)+'\n')
    return receipt


def restore(payload,artifacts,parent,base_map,out):
    saved=json.loads(parent.read_text());heap_parent=(parent.parent/saved['source_checkpoint']).resolve()
    _,bus,arch,abi,maps,load_frame=queue.restore(payload,artifacts,heap_parent,base_map,parent.parent)
    bus.bytes=patch.unpack(saved['ram_overlay']);arch.daif=int(saved['final_DAIF'],16)
    code={int(w[0],16):bytes.fromhex(w[1])for f in json.loads((out/'map/source-receipt.json').read_text())['functions']for w in f['words']}
    assert all(bus.code[pc]==code[pc]for pc in set(code)&set(bus.code));bus.code.update(code);maps.insert(0,(out/'map',code))
    previous=bus.write
    def write(address,data):
        if (STACK<=address and address+len(data)<=STACK+0x10000 or
            0x5088d8<=address and address+len(data)<=0x5096d8 or
            address==0x5088d0 and len(data)==8 and bus.pc==0x84d14 or
            address==0x5085b4 and len(data)==4 and bus.pc==0x876c or
            address==0x5085b8 and len(data)==8 and bus.pc in (0x1cc00,0x87ac) or
            0x508728<=address and address+len(data)<=0x508748 and bus.pc in (0x32e50,0x32e54,0x32e58,0x32e5c,0x32e9c) or
            address in (0x508718,0x508710,0x508700,0x508708) and len(data)==8 and bus.pc in (0x2b864,0x2b874,0x2b880,0x2b8a0) or
            address==0x5087c0 and len(data)==1 and bus.pc==0x3b2b4):
            for j in range(len(data)):bus.bytes.setdefault(address+j,0xcc)
        return previous(address,data)
    bus.write=write
    previous_operation=arch.operation
    def operation(pc,word,a,b):
        if (pc,word)in((0x967d0,0xd5033f9f),(0x967d4,0xd5033fdf),(0x967ec,0xd5033fdf)):
            # Single-CPU synchronous Bus: prior writes have already completed;
            # DSB/ISB affect ordering, with no additional GPR or RAM result.
            arch.operations.append(dict(pc=hex(pc),word=hex(word),result='0x0',contract='serial functional memory barriers'))
            return 0
        return previous_operation(pc,word,a,b)
    arch.operation=operation
    return saved,bus,arch,abi,maps,load_frame


def run(payload,artifact_root,parent,base_map,output,cold_class_lifecycle):
    from initializer_registry_thread import frame_json
    from initializer_got_runtime import run_maps
    from target_task import pack_overlay
    assert cold_class_lifecycle=='COLD_CLASS_FIRST_USE'
    output.mkdir(parents=True,exist_ok=True)
    experiment=dict(hypothesis='S_ZEROFILL proves zero guard initial values for a separately declared cold class lifecycle. Real856a8 produces guard1; complete84c9c produces class-pool slots and its mutex from the existing same-Bus resource inventory before the retained factory resumes.',
        expected='Target-generated guard/pool/singleton and consumer progress, or exact resource dependency with all Frames retained.',
        exclusion='No cold byte admission outside proven S_ZEROFILL, no ready-made singleton/mutex/queue inventory, no claim that native live flag was zero.',
        lifecycle=cold_class_lifecycle,parent_checkpoint=os.path.relpath(parent,output),
        secondary='Use actual4278 default configuration factory/count64 to produce getter index48 backing where dependencies permit.')
    exp=output/'experiment.json'
    if exp.exists():assert json.loads(exp.read_text())==experiment
    else:exp.write_text(json.dumps(experiment,indent=2)+'\n')
    source=build(payload,artifact_root,base_map,output)
    saved,bus,arch,abi,maps,load_frame=restore(payload,artifact_root,parent,base_map,output)
    rows=[];admissions=[];library=C.CDLL(str(output/'reference.so'))
    def value(address,width=8):return int.from_bytes(bytes(bus.bytes[address+j]for j in range(width)),'little')
    def cold_zero(address,width,role):
        section=source['cold_section'];assert int(section['address'],16)<=address<int(section['address'],16)+int(section['size'],16)
        assert address+width<=int(section['address'],16)+int(section['size'],16)
        assert all(address+j not in bus.bytes for j in range(width))
        bus.put(address,bytes(width));admissions.append(dict(address=hex(address),data='00'*width,section=section['name'],
            lifecycle=cold_class_lifecycle,role=role,native_live_value_known=False))
    def cold_byte(address,role):cold_zero(address,1,role)
    def stage(name,frame,boundary=None):
        cache=output/(name+'.json')
        if cache.exists():
            done=json.loads(cache.read_text());assert done['check']['status']=='PASS'
            bus.bytes=patch.unpack(done['ram_overlay']);arch.daif=int(done['final_DAIF'],16)
            frame=load_frame(abi,dict(frame=done['frame']));frame.error=done['error'];frame.detail=int(done['detail'],16)
            rows.append(done['check']);return frame
        initial,ram,daif=frame_json(frame),dict(bus.bytes),arch.daif;frame.error=frame.detail=0;bus.accesses=[]
        target=output/(name+'-target.json')
        if target.exists():
            done=json.loads(target.read_text());assert done['initial_frame']==initial
            frame=load_frame(abi,dict(frame=done['frame']));frame.error=done['error'];frame.detail=int(done['detail'],16)
            bus.bytes=patch.unpack(done['ram_overlay']);arch.daif=int(done['final_DAIF'],16)
            accesses,result=done['accesses'],done['result']
        else:
            result=run_maps(bus,arch,frame,abi,maps,boundary=boundary);accesses=list(bus.accesses)
            target.write_text(json.dumps(dict(initial_frame=initial,frame=frame_json(frame),ram_overlay=pack_overlay({},bus.bytes),
                error=int(frame.error),detail=hex(frame.detail),result=result,accesses=accesses,final_DAIF=hex(arch.daif)),separators=(',',':'))+'\n')
        oracle=heap.original(bus,arch,initial,ram,frame_json(frame),dict(bus.bytes),accesses,daif)
        check=dict(status='PASS',name=name,new_original_instructions=oracle['instructions'],comparisons=oracle['comparisons'],
            stop=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail),result=result)
        cache.write_text(json.dumps(dict(frame=frame_json(frame),ram_overlay=pack_overlay({},bus.bytes),check=check,
            error=int(frame.error),detail=hex(frame.detail),final_DAIF=hex(arch.daif),accesses=accesses),separators=(',',':'))+'\n')
        rows.append(check);return frame
    assert saved['frame']['pc']=='0x85698'
    cold_byte(0x5096d8,'class constructor first-use guard')
    factory=load_frame(abi,dict(frame=saved['frame']))
    factory=stage('cold-class-real-guard-and-factory',factory,queue.RETURN)
    assert value(0x5096d8,1)==library.cold_class_after_guard(0)==1
    assert factory.error==1 and factory.pc==0x84e14 and factory.detail==0x5088d0
    pending_factory=frame_json(factory)
    cold_byte(0x5088c8,'class-pool initialization guard')
    pool=load_frame(abi,dict(frame=saved['frame']))
    pool.pc=0x84c9c;pool.sp=SP;pool.x[30]=RETURN
    pool=stage('complete-class-pool-initializer',pool,RETURN)
    slots=(C.c_ubyte*0xe00)();library.class_pool_initial_slots(slots)
    assert bytes(bus.bytes[0x5088d8+j]for j in range(0xe00))==bytes(slots)
    if not pool.error and pool.pc==RETURN:
        factory=load_frame(abi,dict(frame=pending_factory))
        factory=stage('factory-after-real-class-pool',factory,queue.RETURN)
    pending_pool=frame_json(pool)
    # Independent actual boot-default producer on this same branch. Actual
    # 4278 supplies its own count64 and all other entry arguments.
    config=load_frame(abi,dict(frame=saved['frame']));config.pc=0x4278;config.sp=SP-0x4000;config.x[30]=RETURN
    config=stage('actual-boot-default-configuration-producer',config,0x7bd8)
    if config.error==2 and config.pc==0x32e04:
        config=stage('configuration-real-object-registry-entry',config,0x7bd8)
    if config.error==1 and config.pc==0xbc64 and config.detail==0x50858c:
        hypothesis=dict(hypothesis='BC60 is the actual one-time object-registry initializer: its S_ZEROFILL first-use byte starts zero in a separate cold registry component lifecycle; it then writes1 and32e50..5c produces the four registry globals.',
            input='50858c one byte zero, proven S_ZEROFILL; no registry root pointers supplied',
            expected='Real global zero stores followed by real root allocation, or next strict input.',native_live_registry_known=False)
        (output/'experiment-object-registry.json').write_text(json.dumps(hypothesis,indent=2)+'\n')
        cold_byte(0x50858c,'separate COLD_OBJECT_REGISTRY_FIRST_USE, actual BC60 guard')
        config=stage('cold-object-registry-and-configuration',config,0x7bd8)
    if config.error==1 and config.pc==0x326f8 and config.detail==0x508720:
        hypothesis=dict(hypothesis='The first configuration constructor reads optional print callback508720 before its own later1cde8 publisher. In the explicit first-config bootstrap lifecycle S_ZEROFILL supplies NULL and real3270c selects compiled32734 fallback.',
            input='508720 eight zero-fill bytes; first configuration-constructor ABI, not native live callback',
            expected='Actual fallback selection and base constructor return, then next real configuration dependency.')
        (output/'experiment-config-default-callback.json').write_text(json.dumps(hypothesis,indent=2)+'\n')
        cold_zero(0x508720,8,'COLD_CONFIG_BOOTSTRAP before actual1cde8 callback publisher')
        config=stage('first-config-actual-default-callback',config,0x7bd8)
    if config.error==1 and config.pc==0x32714 and config.detail==0xd4e90:
        from ane_inspect import macho
        from ipc_buffer_validation import read_va
        raw=payload.read_bytes();image=macho(raw);data=read_va(raw,image['segments'],0xd4e90,8)
        assert int.from_bytes(data,'little')==0x2cf5c
        assert all(0xd4e90+j not in bus.bytes for j in range(8));bus.put(0xd4e90,data)
        admissions.append(dict(address='0xd4e90',data=data.hex(),role='actual linked compile-time vtable slot, target-written object vptrd4e80+10',
            origin='target file-backed __DATA declaration, not a runtime global'))
        config=stage('real-virtual-base-method-and-configuration',config,0x7bd8)
    if config.error==1 and config.pc==0x1cbb8 and config.detail==0xd9ce8:
        from ane_inspect import macho
        from ipc_buffer_validation import read_va
        raw=payload.read_bytes();image=macho(raw);data=read_va(raw,image['segments'],0xd9ce8,8)
        assert data.hex()=='0000f00000000000'
        hypothesis=dict(hypothesis='The cold configuration constructor consumes its target file-backed DATA initializer d9ce8=0xf00000 and stores it to config+160.',
            source='actual target __DATA,__data initializer; explicit cold configuration function ABI, native live global not observed',
            expected='Actual1cbc4 field publication, then real constructor dependencies.')
        (output/'experiment-config-data-initializer.json').write_text(json.dumps(hypothesis,indent=2)+'\n')
        assert all(0xd9ce8+j not in bus.bytes for j in range(8));bus.put(0xd9ce8,data)
        admissions.append(dict(address='0xd9ce8',data=data.hex(),role='COLD_CONFIG_BOOTSTRAP target DATA initializer',native_live_value_known=False))
        config=stage('cold-config-real-data-initializer',config,0x7bd8)
    if config.error==1 and config.pc==0x2b84c and config.detail==0x508718:
        hypothesis=dict(hypothesis='The explicit first VM-root construction in boot config sees its S_ZEROFILL singleton slot NULL; actual2b864 publishes the constructed root before platform geometry getters.',
            input='508718 eight zero-fill bytes, cold first-VM-root method lifecycle',expected='Real VM-root writer or next platform dependency; no ready-made object pointer.')
        (output/'experiment-config-first-vm-root.json').write_text(json.dumps(hypothesis,indent=2)+'\n')
        cold_zero(0x508718,8,'COLD_CONFIG_BOOTSTRAP first VM-root slot, writer2b864')
        config=stage('configuration-real-first-vm-root',config,0x7bd8)
    if config.error==1 and config.pc==0x95960 and config.detail==0xd9d7c:
        from ane_inspect import macho
        from ipc_buffer_validation import read_va
        raw=payload.read_bytes();image=macho(raw);data=read_va(raw,image['segments'],0xd9d7c,4)
        assert data.hex()=='08000000'
        hypothesis=dict(hypothesis='The explicit cold configuration VM-root function consumes the target DATA initializer d9d7c=8 (alignment getter9595c), then actual compiled page geometry and VM-root writers run.',
            input='four target file-backed initializer bytes; native live value not observed',
            expected='Actual geometry publications and constructor progress to strict VM/architecture input; no fabricated translation result.')
        (output/'experiment-config-alignment-initializer.json').write_text(json.dumps(hypothesis,indent=2)+'\n')
        assert all(0xd9d7c+j not in bus.bytes for j in range(4));bus.put(0xd9d7c,data)
        admissions.append(dict(address='0xd9d7c',data=data.hex(),role='COLD_CONFIG_BOOTSTRAP target alignment DATA initializer',native_live_value_known=False))
        config=stage('configuration-real-geometry-and-vm-prefix',config,0x7bd8)
    if config.error==1 and config.pc==0x3b2b4 and config.detail==0x5087c0:
        config=stage('real-vm-registration-writer-and-translation-prefix',config,0x7bd8)
    if config.error==1 and config.pc==0x968b8 and config.detail==0x50a548:
        hypothesis=dict(hypothesis='The explicit first VM-root lifecycle uses the target S_ZEROFILL critical-section word50a548 initially unowned. Actual946bc computes IRQ-enable token from prior DAIF;968d4 stores token+1. The real translation wrapper must stop at unavailable AT/PAR state.',
            input='50a548 four zero-fill bytes, software COLD_FIRST_VM_TRANSLATION lock ABI',
            expected='Actual lock-state writer then precise missing AT S1E1R architectural input; no PAR/translation result supplied.')
        (output/'experiment-first-vm-critical-section.json').write_text(json.dumps(hypothesis,indent=2)+'\n')
        cold_zero(0x50a548,4,'COLD_FIRST_VM_TRANSLATION unowned critical-section word')
        config=stage('real-vm-critical-writer-to-missing-translation',config,0x7bd8)
        assert value(0x50a548,4)==library.first_vm_critical_word(0x80)==1
    if config.error==3 and config.pc==0x967d0:
        config=stage('serial-barriers-to-strict-AT',config,0x7bd8)
    library.mutex_result_from_empty_resource_queue.restype=C.c_uint64
    library.mutex_result_from_empty_resource_queue.argtypes=[C.c_uint32,C.c_uint32]
    resource_reader=value(nid.RESOURCES+0x110,4);resource_writer=value(nid.RESOURCES+0x114,4)
    expected_mutex=library.mutex_result_from_empty_resource_queue(resource_reader,resource_writer)
    assert resource_reader==resource_writer and value(0x5088d0)==expected_mutex==(1<<64)-1
    report=dict(status='PASS',paths=rows,new_original_instructions=sum(r['new_original_instructions']for r in rows),
        cold_class_lifecycle=cold_class_lifecycle,cold_inputs=admissions,class_guard=value(0x5096d8,1),
        class_pool_slots_cleared=0xe00,pool_complete=not pool.error and pool.pc==RETURN,
        pool_stop=dict(pc=hex(pool.pc),error=int(pool.error),detail=hex(pool.detail)),
        factory_stop=dict(pc=hex(factory.pc),error=int(factory.error),detail=hex(factory.detail)),
        factory_stop_scope='retained first factory read before class-pool producer; current mutex result is failure, not absent',
        config_stop=dict(pc=hex(config.pc),error=int(config.error),detail=hex(config.detail)),
        singleton_published=all(0x508878+j in bus.bytes for j in range(8)),
        configuration_published=all(0x5085b8+j in bus.bytes for j in range(8)),
        class_pool_mutex_result=hex(value(0x5088d0))if all(0x5088d0+j in bus.bytes for j in range(8))else None,
        resource_queue=dict(address=hex(nid.RESOURCES+0x100),reader=resource_reader,writer=resource_writer,empty=True,
            independent_C_mutex_failure_equal=True),factory_resume_requires_successful_mutex=True,
        translation_dependency=dict(pc=hex(config.pc),word=hex(config.detail),operand_va=hex(config.x[8]),
            operation='AT S1E1R, X8',required='same-domain EL1 translation configuration and page tables / architectural AT result',
            native_translation_result_known=False),
        native_live_class_flag_known=False,old3898_428_inputs_reexecuted=False)
    if report['configuration_published']:
        context=value(0x5085b8);report['configuration_object']=hex(context)
        report['configuration_entry_count']=value(context+0x1b0)
        writes=[r for row in rows for r in json.loads((output/(row['name']+'.json')).read_text())['accesses']if r[0]=='w']
        report['configuration_table_pointer_produced']=any(r[1]in(0x1cc4c,0x1cc8c)and r[2]==context+0x1a8 for r in writes)
        report['configuration_constructor_complete']=not config.error and config.pc==0x7bd8
        report['configuration_publication_status']='actual early self-publication; constructor still pending'
        report['index48_table_default_copied']=False
        assert report['configuration_entry_count']==64
    metadata=dict(source_checkpoint=os.path.relpath(parent,output),reference_kind='checkpoint-relative',
        frame=frame_json(config),frame_error=int(config.error),frame_detail=hex(config.detail),
        final_DAIF=hex(arch.daif),ram_overlay=pack_overlay({},bus.bytes),check=report,
        pending_singleton_factory_frame=frame_json(factory),pending_class_pool_frame=pending_pool,
        pending_queue_consumer_frame=saved['pending_queue_consumer_frame'],
        pending_constructor_tail_frame=saved['pending_constructor_tail_frame'],constructor_frame_scope=saved['constructor_frame_scope'],
        pending_slot_publish_frame=saved['pending_slot_publish_frame'],
        pending_boot_region_tail_frame=saved['pending_boot_region_tail_frame'],
        inherited_paused_producers=saved['inherited_paused_producers'],original_backing=saved['original_backing'])
    (output/'checkpoint.json').write_text(json.dumps(metadata,separators=(',',':'))+'\n')
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:v for k,v in report.items()if k!='paths'},indent=2))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('payload','artifact-root','parent','base-map','output'):parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--cold-class-lifecycle',choices=['COLD_CLASS_FIRST_USE'],required=True)
    run(**vars(parser.parse_args()))
