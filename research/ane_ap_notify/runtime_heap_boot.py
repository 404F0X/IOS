"""Real runtime heap registration -> retained fallback -> command publication.

New inputs are a cold runtime-heap/mutex component ABI and a caller-supplied
software region. The method heap is never enlarged. The real boot helper
checks its total-region bound and selects its own fixed 512KiB runtime part.
"""
import argparse,copy,ctypes as C,inspect,json,os,sys
from pathlib import Path
import patchbay_guard as patch
import command_backing as command
import nid_producer as nid
import task_slot_producer as slots

HEAP,MUTEX,GLOBAL=0x50ad40,0x50ac70,0x50ae20
REGION,REGION_TOTAL,REGION_BYTES=0x78000000,0x180000,0x80000
STACK,SP,RETURN=0x79000000,0x7900ff00,0x79010000
BOOT_ENTRY,BOOT_RUNTIME_DONE=0x93db8,0x93dfc
WINDOWS=((BOOT_ENTRY,BOOT_RUNTIME_DONE),(0x9f2ac,0x9f450),(0x99f98,0x9a4bc),
    (0x93544,0x936d0),(0x9b958,0x9b964),(0xa5354,0xa5360),(0xa5028,0xa5038),(0xa50a0,0xa50ac))


def build(payload,artifacts,base_map,out):
    from ane_inspect import macho
    from ipc_buffer_validation import read_va
    from capstone import Cs,CS_ARCH_ARM64
    from program_variant_build import builder
    raw=payload.read_bytes();parsed=macho(raw);decoder=Cs(CS_ARCH_ARM64,0)
    words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str]for a,z in WINDOWS
        for i in decoder.disasm(read_va(raw,parsed['segments'],a,z-a),a)]
    source=dict(words=words,target_uuid=parsed['uuid'][0],parent_static_receipt='Q/ane-runtime-heap-boot/discovery.json',
        function_ABI='cold runtime heap/mutex on existing synthetic guard branch; separate producer stack',
        software_region=dict(base=hex(REGION),total_size=hex(REGION_TOTAL),admitted_raw_bytes=hex(REGION_BYTES),raw_byte='cc',
            origin='explicit writable software address and caller total size; not native boot memory'),
        runtime_region_writer=dict(pc='0x93df4',word='0101a052',size=hex(REGION_BYTES),call='0x93df8 -> 0x9f2ac'),
        total_size_constraint='actual 93dd4/93dd8 checks caller total size >0x100000',
        cold_declarations=[dict(address=hex(MUTEX),data='00'*8,role='explicit first-use unowned runtime mutex'),
            dict(address=hex(GLOBAL),data='00'*8,role='explicit first-use absent runtime heap; real9f408 publishes pointer')],
        static_region=dict(address='0xd8900',length='0x1000',source='actual file-backed zero bytes, explicit cold static heap ABI'),
        pending_boot_tail='93dfc before separate method-heap replacement; saved, not executed',
        existing_method_heap_resized=False,native_boot_region_known=False)
    path=out/'source.json';path.write_text(json.dumps(source,indent=2)+'\n')
    # Reuse the pure existing builder, adding the target's conditional CMN.
    # No old module execution or donor RAM is part of this code reuse.
    builder_source=inspect.getsource(builder.build)
    builder_source=builder_source.replace("previous = json.loads((base_directory / 'source-receipt.json').read_text())", "previous = {'functions': [], 'unresolved_direct_destinations': []}")
    builder_source=builder_source.replace("(base_directory / 'lifted.inc').read_text()", "''")
    builder_source=builder_source.replace("if instruction.mnemonic == 'prfm':", """if instruction.mnemonic == 'movi' and op == 'v0.2d, #0000000000000000':
                body = 'memset(s->q[0],0,16);break;'
            elif instruction.mnemonic == 'ccmn':
                left=ns['val'](instruction,instruction.operands[0]);right=ns['val'](instruction,instruction.operands[1])
                bits=32 if op.startswith('w') else 64
                body=f'if(cond(s,{instruction.cc})){{a={left};b={right};c=a+b;flags(s,a,b,c,{bits},0,0);}}else{{s->nzcv={instruction.operands[2].imm};}}break;'
            elif instruction.mnemonic == 'prfm':""")
    bound={int(w[0],16):bytes.fromhex(w[1])for w in words}
    def read_code(raw,segments,address,size):return b''.join(bound[a]for a in range(address,address+size,4))
    namespace=dict(builder.__dict__,read_va=read_code,WINDOWS=WINDOWS)
    exec(compile(builder_source,__file__+':existing-builder','exec'),namespace)
    namespace['build'](payload,artifacts,base_map,out/'map')
    subprocess=__import__('subprocess');subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
        '-o',str(out/'reference.so'),str(Path(__file__).with_suffix('.c'))],check=True)
    return source,raw,parsed


def restore(payload,artifacts,parent,base_map,out):
    from check_accounting import load_frame
    saved=json.loads(parent.read_text())
    header=(parent.parent/saved['source_checkpoint']).resolve();header_saved=json.loads(header.read_text())
    guard=(header.parent/header_saved['source_checkpoint']).resolve();guard_saved=json.loads(guard.read_text())
    command_cp=(guard.parent/guard_saved['source_checkpoint']).resolve();command_saved=json.loads(command_cp.read_text())
    nid_cp=(command_cp.parent/command_saved['source_checkpoint']).resolve()
    _,_,bus,arch,abi,maps,_=command.restore(payload,artifacts,nid_cp,base_map,command_cp.parent,True)
    bus.bytes=patch.unpack(saved['ram_overlay']);arch.daif=int(saved['final_DAIF'],16)
    receipt=json.loads((out/'map/source-receipt.json').read_text())
    code={int(w[0],16):bytes.fromhex(w[1])for f in receipt['functions']for w in f['words']}
    assert all(bus.code[pc]==code[pc]for pc in set(code)&set(bus.code));bus.code.update(code);maps.insert(0,(out/'map',code))
    previous_write=bus.write
    def write(address,data):
        if HEAP<=address and address+len(data)<=HEAP+0xc8 or STACK<=address and address+len(data)<=STACK+0x10000:
            for j in range(len(data)):bus.bytes.setdefault(address+j,0xcc)
        return previous_write(address,data)
    bus.write=write
    return saved,bus,arch,abi,maps,load_frame


def original(bus,arch,initial,ram,final,expected,accesses,daif):
    """Existing full original-word oracle with explicit 64-byte DC ZVA ABI."""
    from program_variant import original_check
    source=inspect.getsource(original_check).replace('accesses):','accesses, initial_daif):',1)
    source=source.replace("int(initial_frame['nzcv'], 16) << 28 | 4)","int(initial_frame['nzcv'], 16) << 28 | 4 | initial_daif)")
    marker='        if pc in arch.format_sites:'
    assert marker in source
    source=source.replace(marker,"""        if pc == 0x9baf8:
            # UC emits a memory-write hook even for a failed CAS. Model the
            # serial architectural CAS so the trace contains conditional stores.
            assert bus.code[pc] == bytes.fromhex('0a7cabc8')
            address=machine.reg_read(A.UC_ARM64_REG_X0)
            compare=machine.reg_read(A.UC_ARM64_REG_X11)
            desired=machine.reg_read(A.UC_ARM64_REG_X10)
            bus.pc=pc;old=int.from_bytes(bus.read(address,8),'little')
            if old == compare:
                data=desired.to_bytes(8,'little');bus.write(address,data);machine.mem_write(address,data)
            machine.reg_write(A.UC_ARM64_REG_X11,old)
            machine.reg_write(A.UC_ARM64_REG_PC,pc+4)
            return
        if pc == 0x93588:
            assert bus.code[pc] == bytes.fromhex('23740bd5')
            assert arch.operation(pc,0xd50b7423,machine.reg_read(A.UC_ARM64_REG_X3),0) == 64
            address=machine.reg_read(A.UC_ARM64_REG_X3)&~63
            bus.pc=pc
            for offset in range(0,64,8):
                bus.write(address+offset,bytes(8));machine.mem_write(address+offset,bytes(8))
            machine.reg_write(A.UC_ARM64_REG_PC,pc+4)
            return
"""+marker)
    source=source.replace("assert flatten(observed) == flatten(accesses), 'ordered write bytes'",
        "assert flatten(observed) == flatten(accesses), ('ordered write bytes',len(flatten(observed)),len(flatten(accesses)),next(((i,a,b)for i,(a,b)in enumerate(zip(flatten(observed),flatten(accesses)))if a!=b),None))")
    namespace=dict(original_check.__globals__);exec(compile(source,__file__+':original-oracle','exec'),namespace)
    return namespace['original_check'](bus,arch,initial,ram,final,expected,accesses,daif)


def run(payload,artifact_root,parent,base_map,output):
    from ipc_buffer_validation import read_va
    from initializer_registry_thread import frame_json
    from initializer_got_runtime import run_maps
    from target_task import pack_overlay
    output.mkdir(parents=True,exist_ok=True);assert not(output/'checks.json').exists(),'new function branch already passed'
    source,raw,parsed=build(payload,artifact_root,base_map,output)
    saved,bus,arch,abi,maps,load_frame=restore(payload,artifact_root,parent,base_map,output)
    ancestor=dict(bus.bytes);pending_task=copy.deepcopy(saved['pending_runtime_initializer_frame'])
    assert pending_task['pc']=='0x9f328' and saved['guard_published']
    assert not any(REGION<=a<REGION+REGION_BYTES or STACK<=a<STACK+0x10000 for a in bus.bytes)
    for row in source['cold_declarations']:
        a=int(row['address'],16);data=bytes.fromhex(row['data']);assert all(a+j not in bus.bytes for j in range(len(data)))
        bus.put(a,data)
    static=read_va(raw,parsed['segments'],0xd8900,0x1000);assert static==bytes(0x1000)
    assert all(0xd8900+j not in bus.bytes for j in range(len(static)));bus.put(0xd8900,static)
    bus.put(REGION,b'\xcc'*REGION_BYTES)
    # Runtime metadata remains absent until 9f300 and region methods write it.
    assert all(HEAP+j not in bus.bytes for j in range(0xc8))
    inherited={k:saved[k]for k in('pending_NID_submit_frame','pending_slot_publish_frame','inherited_paused_producers','writeback_value_ABI')}
    inherited.update(source_checkpoint=os.path.relpath(parent,output),reference_kind='checkpoint-relative',
        pending_runtime_initializer_frame=pending_task,software_runtime_heap_ABI=source['function_ABI'],
        native_boot_region_known=False,native_guard_known=False)
    rows=[]
    def stage(name,frame,boundary):
        cached=output/(name+'.json')
        if cached.exists():
            done=json.loads(cached.read_text());assert done['check']['status']=='PASS'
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
        oracle=original(bus,arch,initial,ram,frame_json(frame),dict(bus.bytes),accesses,daif)
        check=dict(status='PASS',name=name,new_original_instructions=oracle['instructions'],comparisons=oracle['comparisons'],
            stop=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail),result=result)
        cached.write_text(json.dumps(dict(inherited,frame=frame_json(frame),ram_overlay=pack_overlay({},bus.bytes),
            check=check,error=int(frame.error),detail=hex(frame.detail),final_DAIF=hex(arch.daif),accesses=accesses),separators=(',',':'))+'\n')
        rows.append(check);return frame
    boot=load_frame(abi,dict(frame=pending_task));boot.pc=BOOT_ENTRY;boot.sp=SP;boot.x[0]=REGION;boot.x[1]=REGION_TOTAL;boot.x[30]=RETURN
    boot=stage('real-runtime-region-registration',boot,BOOT_RUNTIME_DONE)
    if boot.error==2 and boot.pc==0xa5028:
        boot=stage('runtime-region-registration-shared-epilogue',boot,BOOT_RUNTIME_DONE)
    if boot.error or boot.pc!=BOOT_RUNTIME_DONE:
        (output/'boundary.json').write_text(json.dumps(rows[-1],indent=2)+'\n');print(json.dumps(rows[-1],indent=2));return
    def value(address,width=8):return int.from_bytes(bytes(bus.bytes[address+j]for j in range(width)),'little')
    assert value(GLOBAL)==HEAP and value(MUTEX)==0
    library=C.CDLL(str(output/'reference.so'));library.runtime_heap_metadata.argtypes=[C.c_uint64,C.c_void_p,C.c_void_p]
    model=(C.c_ubyte*200)();mask=(C.c_ubyte*200)();library.runtime_heap_metadata(REGION,model,mask)
    assert all(bus.bytes.get(HEAP+j)==model[j]for j in range(200)if mask[j]),'independent region metadata'
    assert value(HEAP+0x80)==2 and value(HEAP+0x88)==0x81000
    assert value(HEAP+0x90)==0xd8900 and value(0xd8910)==REGION and value(REGION+8)==0xd8900
    assert all(bus.bytes[a]==b for a,b in ancestor.items()),'boot registration changed existing method RAM'
    inherited['pending_boot_region_tail_frame']=frame_json(boot)
    allocator=load_frame(abi,dict(frame=pending_task))
    allocator=stage('original-fallback-to-backing-publication',allocator,0x6e998)
    if allocator.error==2 and allocator.pc==0xa50a0:
        allocator=stage('fallback-shared-epilogue-and-publication',allocator,0x6e998)
    if allocator.error or allocator.pc!=0x6e998:
        (output/'boundary.json').write_text(json.dumps(rows[-1],indent=2)+'\n');print(json.dumps(rows[-1],indent=2));return
    expected=(C.c_uint64*7)();library.runtime_heap_allocation.argtypes=[C.c_uint64,C.c_uint64,C.POINTER(C.c_uint64)]
    library.runtime_heap_allocation(REGION,65*703,expected)
    backing=value(nid.OBJECT+0x1ff8);assert backing==expected[2]
    assert value(backing-8)==expected[5] and value(REGION)==expected[4]
    assert value(REGION+8)==0xd8900 and value(REGION+16)==0
    assert bytes(bus.bytes[backing+j]for j in range(65*703))==bytes(65*703)
    inherited['completed_backing_initializer_frame']=frame_json(allocator)
    consumer=load_frame(abi,dict(frame=saved['pending_NID_submit_frame']))
    consumer=stage('original-NID-consumes-backing',consumer,0x76f5c)
    descriptor=int(saved['pending_NID_submit_frame']['x'][19],16)
    assert value(descriptor+0x10)==expected[6]
    # Method heap inventory and contents remain the inherited 7096-byte state.
    method={a:b for a,b in ancestor.items()if nid.HEAP<=a<nid.HEAP+0x100 or nid.BLOCK<=a<nid.BLOCK+0x2008}
    assert all(bus.bytes[a]==b for a,b in method.items())
    report=dict(status='PASS',paths=rows,new_original_instructions=sum(r['new_original_instructions']for r in rows),
        cold_runtime_heap_and_mutex_ABI=True,software_region=source['software_region'],runtime_region_size_from_target=REGION_BYTES,
        runtime_heap_published_by_target=True,region_registration_C_metadata_equal=True,allocation_C_layout_equal=True,
        request_bytes=65*703,allocated_block_bytes=expected[0],actual_backing=hex(backing),zeroed_payload_bytes=65*703,
        command_backing_published=True,actual_descriptor_command=hex(value(descriptor+0x10)),NID=1,
        original_consumer_resumed=True,consumer_stop=dict(pc=hex(consumer.pc),error=int(consumer.error),detail=hex(consumer.detail)),
        method_heap_7096_bytes_preserved=True,pending_boot_region_tail=hex(boot.pc),complete_boot_region_helper_returned=False,
        native_boot_region_known=False,entropy_origin='inherited synthetic-entropy/non-native guard branch',
        DC_ZVA_ABI='existing explicit 64-byte granule; target and original oracle use same architectural contract',
        CAS_oracle_ABI='9baf8 serial architectural conditional store; avoids UC failed-CAS write-hook artifact',
        old126_8_128_2954_inputs_reexecuted=False)
    metadata=dict(inherited,frame=frame_json(consumer),frame_error=int(consumer.error),frame_detail=hex(consumer.detail),
        final_DAIF=hex(arch.daif),ram_overlay=pack_overlay({},bus.bytes),check=report)
    (output/'checkpoint.json').write_text(json.dumps(metadata,separators=(',',':'))+'\n')
    (output/'boundary.json').write_text(json.dumps(report['consumer_stop'],indent=2)+'\n')
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('payload','artifact-root','parent','base-map','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(**vars(parser.parse_args()))
