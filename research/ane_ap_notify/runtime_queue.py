"""Real queue-state writer and singleton factory on the retained ANE Bus.

The constructor suffix is a named function-boundary ABI: X19 is the retained
manager, SP names a separate writable caller stack. Its missing configuration
service remains strict. Singleton-factory arguments are actual caller constants.
"""
import argparse,copy,ctypes as C,inspect,json,os
from pathlib import Path
import runtime_heap_boot as heap
import patchbay_guard as patch
import nid_producer as nid

STACK,SP,RETURN=0x7a000000,0x7a00ff00,0x7a010000
WINDOWS=((0x58254,0x582e4),(0x1e83c,0x1e888),(0x50e08,0x5114c),
         (0x62acc,0x62b58),(0x85650,0x857bc),(0x9f4a0,0x9f50c),
         (0x76f54,0x76f8c),(0x770ac,0x77140),(0x77230,0x77280),(0x77818,0x7792c))


def static_metadata(payload):
    from ane_inspect import macho
    from ipc_buffer_validation import read_va
    from capstone import Cs,CS_ARCH_ARM64
    raw=payload.read_bytes();parsed=macho(raw);cs=Cs(CS_ARCH_ARM64,0)
    ranges=((0x3d2a0,0x3d2b4),(0x57e58,0x57ea4),(0x1cb34,0x1ccac),(0x85690,0x856ac))
    return dict(upstream_words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str]for a,z in ranges
                for i in cs.disasm(read_va(raw,parsed['segments'],a,z-a),a)],
        adjacent_manager_fields={
            '0x188':dict(writer='57e74',source='constructor stack arg at X29+10'),
            '0x18c':dict(writer='57e80',source='constructor W4'),
            '0x190':dict(writer='57e84',source='constructor W5'),
            '0x194':dict(writer='57e6c',source='constructor W6'),
            '0x198':dict(writer='57e94',source='target constant 64'),
            '0x19c':dict(writer='57e8c',source='constructor W7'),
            '0x1a0':dict(writer='57e98',source='constructor W6*W4'),
            '0x1a4':dict(writer='57e9c',source='constructor W6*W5'),
            '0x1b70':dict(writer='58270',source='target XZR, executed')},
        configuration_dependency=dict(global_address='0x5085b8',writer='0x1cc00',
            constructor_entry='0x1cb34',getter_entry='0x1e83c',index=48,
            table_pointer='object+1a8, allocated/published at1cc40/1cc4c',
            table_length='object+1b0, caller constructor X3, store1cbf0',
            queue_constructor_call='58280 calls getter; 58284 reads low8 of returned uint32'),
        class_once_flag=dict(address='0x5096d8',width=1,reader='0x85698',writer='0x856a8',
            operation='read bit0; if clear then set1; current lifecycle input remains strict'))


def build(payload,artifacts,base_map,out):
    from ane_inspect import macho
    from ipc_buffer_validation import read_va
    from capstone import Cs,CS_ARCH_ARM64
    from program_variant_build import builder
    raw=payload.read_bytes();parsed=macho(raw);decoder=Cs(CS_ARCH_ARM64,0)
    words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str]for a,z in WINDOWS
           for i in decoder.disasm(read_va(raw,parsed['segments'],a,z-a),a)]
    # The only new SIMD immediate is the constructor's eight FF queue states.
    source=inspect.getsource(builder.build)
    source=source.replace("previous = json.loads((base_directory / 'source-receipt.json').read_text())", "previous = {'functions': [], 'unresolved_direct_destinations': []}")
    source=source.replace("(base_directory / 'lifted.inc').read_text()", "''")
    source=source.replace("if instruction.mnemonic == 'prfm':", """if instruction.mnemonic == 'movi' and op in ('v0.2d, #0000000000000000','v0.2d, #0xffffffffffffffff'):
                byte=255 if 'ffffffff' in op else 0
                body=f'memset(s->q[0],{byte},16);break;'
            elif instruction.mnemonic == 'prfm':""")
    bound={int(w[0],16):bytes.fromhex(w[1])for w in words}
    def read_code(raw,segments,address,size):return b''.join(bound[a]for a in range(address,address+size,4))
    namespace=dict(builder.__dict__,read_va=read_code,WINDOWS=WINDOWS)
    exec(compile(source,__file__+':existing-builder','exec'),namespace)
    namespace['build'](payload,artifacts,base_map,out/'map')
    import subprocess
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(out/'reference.so'),
                    str(Path(__file__).with_suffix('.c'))],check=True)
    receipt=dict(words=words,queue_writer=dict(pc='0x58268',instruction='str d0, [x19,#0x180]',
        upstream='57d94 manager base constructor; 58258 MOVI supplies eight FF bytes',
        invalid_state=255,queue_count=8),
        singleton_writer=dict(pc='0x50e1c',call='50e08 ->62acc ->50e24; 510d8 also publishes self'),
        actual_factory_caller=dict(words=[hex(x)for x in (0x3d2a0,0x3d2a4,0x3d2a8,0x3d2ac,0x3d2b0)],
            X0='0x5072676d',X1='0x14',X2='0x64',origin='target immediate arguments, no caller RAM required'),
        constructor_suffix_ABI=dict(entry='0x58254',X19=hex(nid.OBJECT),SP=hex(SP),
            role='separate constructor-tail method ABI on synthetic function branch; constructor resource prefix is pending',
            frame_scope='finite prefix; native constructor prologue/callee-save storage remains pending before epilogue',
            input_queue_states_provided=False,configuration_service_supplied=False),
        native_queue_constructor_lifecycle_known=False,
        original_check='retained heap.original with same serial CAS/DC ZVA/PAC architecture; ordinary original words in Unicorn')
    receipt.update(static_metadata(payload))
    (out/'source.json').write_text(json.dumps(receipt,indent=2)+'\n')
    return receipt


def restore(payload,artifacts,parent,base_map,out):
    saved=json.loads(parent.read_text())
    patch_parent=(parent.parent/saved['source_checkpoint']).resolve()
    _,bus,arch,abi,maps,load_frame=heap.restore(payload,artifacts,patch_parent,base_map,parent.parent)
    bus.bytes=patch.unpack(saved['ram_overlay']);arch.daif=int(saved['final_DAIF'],16)
    code={int(w[0],16):bytes.fromhex(w[1])for f in json.loads((out/'map/source-receipt.json').read_text())['functions']for w in f['words']}
    assert all(bus.code[pc]==code[pc]for pc in set(code)&set(bus.code));bus.code.update(code);maps.insert(0,(out/'map',code))
    previous=bus.write
    def write(address,data):
        if STACK<=address and address+len(data)<=STACK+0x10000 or address==0x508878 and len(data)==8 and bus.pc in (0x50e1c,0x510d8):
            for j in range(len(data)):bus.bytes.setdefault(address+j,0xcc)
        return previous(address,data)
    bus.write=write
    return saved,bus,arch,abi,maps,load_frame


def run(payload,artifact_root,parent,base_map,output):
    from initializer_registry_thread import frame_json
    from initializer_got_runtime import run_maps
    from target_task import pack_overlay
    output.mkdir(parents=True,exist_ok=True)
    experiment=dict(hypothesis='Actual manager constructor MOVI/STR produces eight invalid queue states FF, allowing retained NID consumer to reach its singleton dependency; actual singleton factory can then be invoked with native immediate caller arguments on the same Bus.',
        expected='Produced queue bytes, unchanged existing method heap/backing, preserved constructor/consumer Frames; singleton factory either produces live singleton or stops at its exact strict input.',
        exclusion='If target writer does not produce FF bytes or if isolated constructor-tail ABI requires an unknown earlier resource before those stores, retain the strict Frame and reject that suffix ABI.',
        parent_checkpoint=os.path.relpath(parent,output),old_passed_inputs_reexecuted=False,
        lifecycle='explicit constructor-tail ABI plus actual singleton method invocation, inherited synthetic-entropy/software-region branch')
    experiment_path=output/'experiment.json'
    if experiment_path.exists():assert json.loads(experiment_path.read_text())==experiment
    else:experiment_path.write_text(json.dumps(experiment,indent=2)+'\n')
    source=build(payload,artifact_root,base_map,output)
    saved,bus,arch,abi,maps,load_frame=restore(payload,artifact_root,parent,base_map,output)
    ancestor=dict(bus.bytes);rows=[]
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
    def value(address,width=8):return int.from_bytes(bytes(bus.bytes[address+j]for j in range(width)),'little')
    assert saved['frame']['pc']=='0x76f54' and all(nid.OBJECT+0x180+j not in bus.bytes for j in range(8))
    assert not any(STACK<=a<STACK+0x10000 for a in bus.bytes)
    ctor=load_frame(abi,dict(frame=saved['frame']));ctor.pc=0x58254;ctor.sp=SP;ctor.x[19]=nid.OBJECT
    ctor=stage('constructor-produces-invalid-queue-states',ctor)
    library=C.CDLL(str(output/'reference.so'));states=(C.c_ubyte*8)();library.queue_initial_states(states)
    assert bytes(bus.bytes[nid.OBJECT+0x180+j]for j in range(8))==bytes(states)
    assert value(nid.OBJECT+0x1b70)==0
    assert ctor.error==1 and ctor.pc==0x58274 and ctor.detail==0x5085b8
    pending_ctor=frame_json(ctor)
    consumer=load_frame(abi,dict(frame=saved['frame']))
    consumer=stage('retained-consumer-observes-produced-state',consumer)
    assert consumer.error==1 and consumer.pc==0x76f58 and consumer.detail==0x508878
    pending_consumer=frame_json(consumer)
    # Actual native caller 3d2a0..3d2b0 supplies only immediates to this factory.
    factory=load_frame(abi,dict(frame=saved['frame']));factory.pc=0x50e08;factory.sp=SP-0x4000
    factory.x[0],factory.x[1],factory.x[2],factory.x[30]=0x5072676d,0x14,0x64,RETURN
    before_header=value(heap.REGION)
    factory=stage('actual-singleton-factory',factory,RETURN)
    report=dict(status='PASS',paths=rows,new_original_instructions=sum(r['new_original_instructions']for r in rows),
        queue_states=bytes(states).hex(),queue_states_produced_by='58258 MOVI ->58268 STR D0',
        consumer_observed_queue_state=int(consumer.x[23]),
        current=dict(pc=hex(factory.pc),error=int(factory.error),detail=hex(factory.detail)),
        constructor_tail_stop=dict(pc=hex(ctor.pc),error=int(ctor.error),detail=hex(ctor.detail)),
        consumer_stop=dict(pc=hex(consumer.pc),error=int(consumer.error),detail=hex(consumer.detail)),
        singleton_published=all(0x508878+j in bus.bytes for j in range(8)),
        factory_caller=source['actual_factory_caller'],
        function_ABI=source['constructor_suffix_ABI'],native_constructor_lifecycle_known=False,
        source_entropy_and_region='inherited explicit synthetic-entropy/software-region branch',old3898_2954_inputs_reexecuted=False)
    if factory.pc>=0x85650 and factory.pc<=0x857bc:
        expected=(C.c_uint64*4)();library.queue_global_object.argtypes=[C.c_uint64,C.c_uint64,C.c_uint64,C.POINTER(C.c_uint64)]
        library.queue_global_object(heap.REGION,before_header,0xc8a8,expected)
        assert int(factory.x[19])==expected[0]
        assert value(heap.REGION)==expected[1] and value(expected[0]-8)==expected[2]
        assert value(expected[0])==0xd83e0
        report.update(actual_factory_object=hex(expected[0]),actual_factory_block_bytes=expected[3],independent_allocation_C_equal=True)
    assert value(nid.OBJECT+0x1ff8)==int(saved['check']['actual_backing'],16)
    method={a:b for a,b in ancestor.items()if nid.HEAP<=a<nid.HEAP+0x100 or nid.BLOCK<=a<nid.BLOCK+0x2008}
    assert all(bus.bytes[a]==b for a,b in method.items())
    metadata=dict(source_checkpoint=os.path.relpath(parent,output),reference_kind='checkpoint-relative',
        frame=frame_json(factory),frame_error=int(factory.error),frame_detail=hex(factory.detail),
        final_DAIF=hex(arch.daif),ram_overlay=pack_overlay({},bus.bytes),check=report,
        pending_constructor_tail_frame=pending_ctor,pending_queue_consumer_frame=pending_consumer,
        constructor_frame_scope=source['constructor_suffix_ABI']['frame_scope'],
        pending_slot_publish_frame=saved['pending_slot_publish_frame'],
        pending_boot_region_tail_frame=saved['pending_boot_region_tail_frame'],
        inherited_paused_producers=saved['inherited_paused_producers'],
        original_backing= saved['check']['actual_backing'],native_boot_region_known=False)
    (output/'checkpoint.json').write_text(json.dumps(metadata,separators=(',',':'))+'\n')
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:v for k,v in report.items()if k!='paths'},indent=2))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('payload','artifact-root','parent','base-map','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(**vars(parser.parse_args()))
