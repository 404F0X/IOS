"""Complete target RTBuddy STKG handler and explicit ANE writeback value ABI.

OSData calls are bounded software services; PAC instructions use an explicit
plain-pointer abstraction. Entropy has no default. Native entropy, pointer
authentication and AP/firmware transport are not supplied by this component.
"""
import argparse,ctypes as C,copy,json,os,struct,subprocess,sys
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM64
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn import arm64_const as A

B=0xfffffe0000000000
HANDLER,GETTER,FIND,FACTORY,RANDOM=B+0xa698318,B+0xa698070,B+0xa67b2f0,B+0x85875b4,B+0x8138a3c
RETURN=0x76000000
WINDOW,BYTES,LENGTH,RELEASE=0x76010000,0x76010100,0x76010200,0x76010300
OWNER_VT,VIEW_VT,STACK=0x76021000,0x76022000,0x76030000
RECORD,MANAGER,PATCHBAY,OWNER,VIEW=0x76040000,0x76050000,0x76051000,0x76052000,0x76053000
HEADER=bytes.fromhex('474b545308000000')
REGS=list(range(A.UC_ARM64_REG_X0,A.UC_ARM64_REG_X0+29))+[A.UC_ARM64_REG_X29,A.UC_ARM64_REG_X30]


def overlay(memory):
    rows=[]
    for a in sorted(memory):
        if rows and a==int(rows[-1]['address'],16)+len(rows[-1]['data'])//2:rows[-1]['data']+=f'{memory[a]:02x}'
        else:rows.append(dict(address=hex(a),data=f'{memory[a]:02x}'))
    return rows


def unpack(rows):return{int(row['address'],16)+j:b for row in rows for j,b in enumerate(bytes.fromhex(row['data']))}


def snapshot(uc):
    return dict(x=[hex(uc.reg_read(r))for r in REGS],sp=hex(uc.reg_read(A.UC_ARM64_REG_SP)),
        pc=hex(uc.reg_read(A.UC_ARM64_REG_PC)),nzcv=hex(uc.reg_read(A.UC_ARM64_REG_NZCV)),
        q=''.join(uc.reg_read(A.UC_ARM64_REG_Q0+j).to_bytes(16,'little').hex()for j in range(32)))


def build(parent,out):
    supplied=json.loads((parent/'ap-source.json').read_text());functions=[copy.deepcopy(f)for f in supplied['functions']if int(f['entry'],16)in(HANDLER,FIND)]
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'recovery'));from rebind_21g93 import KC
    image=KC(Path(supplied['kernel']));decoder=Cs(CS_ARCH_ARM64,0);words=[]
    for pc in range(GETTER,B+0xa6980fc,4):
        raw,owner=image.word(pc);i=list(decoder.disasm(raw,pc))[0];words.append([hex(pc),raw.hex(),i.mnemonic,i.op_str])
    functions.append(dict(entry=hex(GETTER),end=hex(B+0xa6980fc),member=owner['member'],words=words))
    source=dict(parent_AP_source=str(parent/'ap-source.json'),identities=supplied['identities'],functions=functions,
        function_ABI=dict(entry=hex(HANDLER),manager=hex(MANAGER),cached_patchbay=hex(PATCHBAY),record=hex(RECORD),
            record_header=HEADER.hex(),initial_payload='absent until explicit entropy service writes',length=8),
        service_ABI=['bounded owner.getBytesNoCopy(offset,size)', 'OSData::withBytesNoCopy(data,length) finite handle',
            'view.getBytesNoCopy()', 'view.getLength()', 'view.release()', 'read_random output bytes explicitly provided by caller'],
        PAC_abstraction='plain pointers; PACIBSP/AUTIBSP/AUTDA retain pointers; RETAB/BLRAA use declared pointers; virtual slot/diversity checked; no native PAC claim',
        entropy_origin='synthetic-entropy/non-native; explicit CLI payload+selector only',native_PRNG_known=False,
        native_AP_patchbay_object_lifecycle_known=False,native_AP_firmware_writeback_transport_known=False)
    (out/'source.json').write_text(json.dumps(source,indent=2)+'\n')
    (out/'ap-target.asm').write_text('\n'.join(' '.join(w)for f in functions for w in f['words'])+'\n')
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(out/'reference.so'),str(Path(__file__).with_suffix('.c'))],check=True)
    return source


def fresh(source):
    memory={RECORD+j:b for j,b in enumerate(HEADER)}
    def put(a,x):memory.update((a+j,b)for j,b in enumerate(x))
    def word(a,x,n=8):put(a,x.to_bytes(n,'little'))
    # Existing cached patchbay is an upstream function ABI, not a recovered
    # native allocation. Payload storage itself is deliberately undefined.
    word(MANAGER+0xc0,PATCHBAY);word(PATCHBAY+0x10,OWNER);word(PATCHBAY+0x18,0,4)
    word(OWNER,OWNER_VT);word(OWNER_VT+0xe0,WINDOW)
    for off,target in[(0xd8,BYTES),(0xa0,LENGTH),(0x28,RELEASE)]:word(VIEW_VT+off,target)
    frame=dict(x=[hex(0xac000000+j)for j in range(31)],sp=hex(STACK+0x3f00),pc=hex(HANDLER),nzcv='0xa0000000',q='a5'*512)
    frame['x'][0]=hex(MANAGER);frame['x'][30]=hex(RETURN)
    return dict(schema=1,frame=frame,ram_overlay=overlay(memory),services=[],original_instructions=0,target_pcs=[],target_accesses=[],
        entropy_inputs={},PAC_abstraction=source['PAC_abstraction'],handler_returned=False)


def ap_execute(source,saved,entropy,selector,out):
    state=copy.deepcopy(saved);memory=unpack(state['ram_overlay']);initial_frame=copy.deepcopy(state['frame'])
    initial_ram=overlay(memory);calls=state['services'];new_pcs=[];new_access=[];pending=None
    code={int(w[0],16):bytes.fromhex(w[1])for f in source['functions']for w in f['words']}
    decoded={int(w[0],16):(w[2],w[3])for f in source['functions']for w in f['words']}
    service_tokens={WINDOW,BYTES,LENGTH,RELEASE,FACTORY,RANDOM}
    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM);uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    pages={a&~4095 for a in code}|{a&~4095 for a in memory}|{x&~4095 for x in service_tokens}|{RETURN}
    pages|=set(range(STACK,STACK+0x4000,4096))|{VIEW&~4095}
    for page in pages:uc.mem_map(page,4096)
    for a,data in code.items():uc.mem_write(a,data)
    for row in overlay(memory):uc.mem_write(int(row['address'],16),bytes.fromhex(row['data']))
    for r,x in zip(REGS,state['frame']['x']):uc.reg_write(r,int(x,16))
    uc.reg_write(A.UC_ARM64_REG_SP,int(state['frame']['sp'],16));uc.reg_write(A.UC_ARM64_REG_PSTATE,int(state['frame']['nzcv'],16)|4)
    q=bytes.fromhex(state['frame']['q'])
    for j in range(32):uc.reg_write(A.UC_ARM64_REG_Q0+j,int.from_bytes(q[j*16:j*16+16],'little'))
    def put(a,data):
        memory.update((a+j,b)for j,b in enumerate(data));uc.mem_write(a,data)
    def service(pc):
        nonlocal pending
        x=[uc.reg_read(r)for r in REGS];kind=None;argument=None;result=x[0];writes=[]
        if pc==WINDOW:
            assert x[0]==OWNER and 0<=x[1]and x[1]+x[2]<=16,(pc,x[:3])
            kind='owner.getBytesNoCopy';argument=[x[1],x[2]];result=RECORD+x[1]
        elif pc==FACTORY:
            assert x[:2]==[RECORD+8,8]
            kind='OSData.withBytesNoCopy';argument=[8,8];result=VIEW
            put(VIEW,VIEW_VT.to_bytes(8,'little'));writes=[dict(address=hex(VIEW),data=VIEW_VT.to_bytes(8,'little').hex())]
        elif pc==BYTES:
            assert x[0]==VIEW;kind='view.getBytesNoCopy';argument=[8,0];result=RECORD+8
        elif pc==LENGTH:
            assert x[0]==VIEW;kind='view.getLength';argument=[8,0];result=8
        elif pc==RELEASE:
            assert x[0]==VIEW;kind='view.release';argument=[0,0]
        elif pc==RANDOM:
            done=sum(row['kind']=='read_random'for row in calls)
            data=entropy if done==0 else selector
            expected=8 if done==0 else 1
            assert x[1]==expected and x[0]==(RECORD+8 if done==0 else int(state['handler_SP'],16)-0x40+0xf)
            if data is None:
                pending=dict(kind='explicit_entropy_input',pc=hex(pc),call=done,width=expected,destination=hex(x[0]),
                    return_pc=hex(x[30]),origin_required='synthetic-entropy/non-native bytes, or genuinely sourced PRNG input')
                uc.emu_stop();return
            assert len(data)==expected
            key='payload'if done==0 else'selector';state['entropy_inputs'][key]=dict(data=data.hex(),origin='synthetic-entropy/non-native',provided_by='explicit caller argument')
            kind='read_random';argument=[8 if done==0 else(1<<64)-1,expected]
            put(x[0],data);writes=[dict(address=hex(x[0]),data=data.hex(),origin='synthetic-entropy/non-native')]
        else:raise AssertionError(hex(pc))
        calls.append(dict(index=len(calls),pc=hex(pc),caller_return=hex(x[30]),kind=kind,normalized_arguments=argument,
            arguments=[hex(v)for v in x[:3]],result=hex(result),writes=writes))
        uc.reg_write(REGS[0],result);uc.reg_write(A.UC_ARM64_REG_PC,x[30])
    def instruction(u,pc,n,ctx):
        if pc==RETURN:u.emu_stop();return
        if pc in service_tokens:service(pc);return
        assert pc in decoded,hex(pc)
        mnemonic,operands=decoded[pc];new_pcs.append(hex(pc))
        if pc==HANDLER:state['handler_SP']=hex(u.reg_read(A.UC_ARM64_REG_SP))
        if mnemonic in('pacibsp','autibsp','autda'):
            u.reg_write(A.UC_ARM64_REG_PC,pc+4)
        elif mnemonic=='retab':u.reg_write(A.UC_ARM64_REG_PC,u.reg_read(REGS[30]))
        elif mnemonic=='blraa':
            pointer=u.reg_read(REGS[8]);modifier=u.reg_read(REGS[17])
            expected={WINDOW:(OWNER_VT+0xe0,0xaf97),BYTES:(VIEW_VT+0xd8,0xd240),
                LENGTH:(VIEW_VT+0xa0,0xbb9b),RELEASE:(VIEW_VT+0x28,0x3a87)}
            slot,diversity=expected[pointer];assert modifier==(slot&((1<<48)-1))|(diversity<<48),(hex(pc),hex(modifier))
            u.reg_write(REGS[30],pc+4);u.reg_write(A.UC_ARM64_REG_PC,pointer)
    def read(u,kind,a,n,value,ctx):
        assert all(a+j in memory for j in range(n)),('undefined AP component read',hex(u.reg_read(A.UC_ARM64_REG_PC)),hex(a),n)
        data=bytes(memory[a+j]for j in range(n));u.mem_write(a,data)
        new_access.append(dict(op='read',pc=hex(u.reg_read(A.UC_ARM64_REG_PC)),address=hex(a),data=data.hex()))
    def write(u,kind,a,n,value,ctx):
        assert STACK<=a and a+n<=STACK+0x4000 or RECORD+8<=a and a+n<=RECORD+16
        data=(value&((1<<(n*8))-1)).to_bytes(n,'little');memory.update((a+j,b)for j,b in enumerate(data))
        new_access.append(dict(op='write',pc=hex(u.reg_read(A.UC_ARM64_REG_PC)),address=hex(a),data=data.hex()))
    uc.hook_add(UC_HOOK_CODE,instruction);uc.hook_add(UC_HOOK_MEM_READ,read);uc.hook_add(UC_HOOK_MEM_WRITE,write)
    uc.emu_start(int(state['frame']['pc'],16),0,count=10000)
    state.update(frame=snapshot(uc),ram_overlay=overlay(memory),required=pending,handler_returned=uc.reg_read(A.UC_ARM64_REG_PC)==RETURN)
    state['original_instructions']+=len(new_pcs);state['target_pcs']+=new_pcs;state['target_accesses']+=new_access
    stage=dict(initial_frame=initial_frame,initial_ram=initial_ram,final_frame=state['frame'],new_original_instructions=len(new_pcs),
        target_pcs=new_pcs,target_accesses=new_access,required=pending,service_calls_total=len(calls))
    state.setdefault('stages',[]).append(stage)
    (out/'ap-checkpoint.json').write_text(json.dumps(state,indent=2)+'\n')
    if pending:
        pause=out/('ap-needs-'+('payload'if pending['call']==0 else'selector')+'.json')
        if not pause.exists():pause.write_text(json.dumps(state,indent=2)+'\n')
    return state


class Call(C.Structure):_fields_=[('kind',C.c_uint32),('a',C.c_uint64),('b',C.c_uint64)]


def compare_C(state,out):
    memory=unpack(state['ram_overlay']);record=bytes(memory[RECORD+j]for j in range(16))
    assert record[:8]==HEADER and state['handler_returned']
    entropy=bytes.fromhex(state['entropy_inputs']['payload']['data']);selector=bytes.fromhex(state['entropy_inputs']['selector']['data'])[0]
    model=(C.c_ubyte*16).from_buffer_copy(HEADER+b'\xa5'*8);random=(C.c_ubyte*8).from_buffer_copy(entropy);calls=(Call*16)();count=C.c_uint()
    library=C.CDLL(str(out/'reference.so'));library.patchbay_guard_reference.argtypes=[C.c_void_p,C.c_void_p,C.c_uint8,C.POINTER(Call),C.POINTER(C.c_uint)]
    assert library.patchbay_guard_reference(model,random,selector,calls,C.byref(count))==1
    ids={'owner.getBytesNoCopy':1,'OSData.withBytesNoCopy':2,'view.getBytesNoCopy':3,'view.getLength':4,'read_random':5,'view.release':6}
    actual=[(ids[row['kind']],*row['normalized_arguments'])for row in state['services']]
    assert actual==[(row.kind,row.a,row.b)for row in calls[:count.value]]
    assert bytes(model)==record
    assert all(state['frame']['x'][j]==state['stages'][0]['initial_frame']['x'][j]for j in range(19,30))
    assert state['frame']['sp']==state['stages'][0]['initial_frame']['sp']
    assert state['frame']['q']==state['stages'][0]['initial_frame']['q']
    return record,dict(full_header_payload_C_equal=True,all_service_order_arguments_C_equal=True,
        selector=selector,zero_byte_index=selector%8,record=record.hex(),payload=record[8:].hex(),
        target_handler_returned=True,callee_saved_GPR_SP_Q_preserved=True)


def firmware_continue(payload,artifacts,parent,base_map,record,out):
    import command_backing as command
    import nid_producer as nid
    import stack_guard_producer as guard
    from check_accounting import load_frame
    from initializer_got_runtime import run_maps
    from initializer_registry_thread import frame_json
    from target_task import pack_overlay
    saved=json.loads((parent/'checkpoint.json').read_text())
    guard_cp=(parent/saved['source_checkpoint']).resolve();guard_saved=json.loads(guard_cp.read_text())
    command_cp=(guard_cp.parent/guard_saved['source_checkpoint']).resolve();command_saved=json.loads(command_cp.read_text())
    nid_cp=(command_cp.parent/command_saved['source_checkpoint']).resolve()
    _,_,bus,arch,abi,maps,_=command.restore(payload,artifacts,nid_cp,base_map,command_cp.parent,True)
    bus.bytes=unpack(saved['ram_overlay']);arch.daif=int(saved['final_DAIF'],16)
    for directory in [guard_cp.parent/'map']:
        receipt=json.loads((directory/'source-receipt.json').read_text());code={int(w[0],16):bytes.fromhex(w[1])for f in receipt['functions']for w in f['words']}
        assert all(bus.code[pc]==code[pc]for pc in set(bus.code)&set(code));bus.code.update(code);maps.insert(0,(directory,code))
    frame=load_frame(abi,dict(frame=saved['frame']));assert frame.pc==0x937f8
    assert all(guard.DATA+j not in bus.bytes and guard.GUARD+j not in bus.bytes for j in range(8))
    assert bytes(bus.bytes[guard.LENGTH+j]for j in range(4))==record[4:8]
    original_ram=dict(bus.bytes);bus.put(guard.DATA,record[8:])
    previous_write=bus.write
    def guard_output(address,data):
        # Writable destination is an extent, not a supplied guard value.
        # Undefined bytes become present only as this target store commits.
        if guard.GUARD<=address and address+len(data)<=guard.GUARD+8:
            for j in range(len(data)):bus.bytes.setdefault(address+j,0xcc)
        return previous_write(address,data)
    bus.write=guard_output
    transfer=dict(interface='EXPLICIT_PATCHBAY_WRITEBACK_VALUE_ABI',source_checkpoint='ap-checkpoint.json',
        source_payload=hex(RECORD+8),destination_payload=hex(guard.DATA),bytes=record[8:].hex(),length=8,
        origin='synthetic-entropy/non-native',native_AP_firmware_transport_executed=False)
    initial,ram,daif=frame_json(frame),dict(bus.bytes),arch.daif;frame.error=frame.detail=0;bus.accesses=[]
    target=out/'firmware-target.json'
    if target.exists():
        done=json.loads(target.read_text());assert done['initial_frame']==initial
        frame=load_frame(abi,dict(frame=done['frame']));bus.bytes=unpack(done['ram_overlay']);arch.daif=int(done['final_DAIF'],16)
        result,accesses=done['result'],done['accesses']
    else:
        result=run_maps(bus,arch,frame,abi,maps,boundary=guard.RETURN);accesses=list(bus.accesses)
        target.write_text(json.dumps(dict(initial_frame=initial,frame=frame_json(frame),ram_overlay=pack_overlay({},bus.bytes),
            result=result,accesses=accesses,final_DAIF=hex(arch.daif)),indent=2)+'\n')
    reused_prefix=0
    if frame.pc==0x937fc and result['stop'][0]=='strict':
        # The first run already compared its one retired load with Unicorn
        # before detecting this undefined destination. Preserve that result
        # and resume the saved store with an explicit writable-output extent.
        assert accesses==[['r',0x937f8,guard.DATA,8,record[8:].hex()]]
        reused_prefix=1;initial,ram,daif=frame_json(frame),dict(bus.bytes),arch.daif
        frame.error=frame.detail=0;bus.accesses=[];publication=out/'firmware-publication-target.json'
        if publication.exists():
            done=json.loads(publication.read_text());assert done['initial_frame']==initial
            frame=load_frame(abi,dict(frame=done['frame']));bus.bytes=unpack(done['ram_overlay']);arch.daif=int(done['final_DAIF'],16)
            result,accesses=done['result'],done['accesses']
        else:
            result=run_maps(bus,arch,frame,abi,maps,boundary=guard.RETURN);accesses=list(bus.accesses)
            publication.write_text(json.dumps(dict(initial_frame=initial,frame=frame_json(frame),ram_overlay=pack_overlay({},bus.bytes),
                result=result,accesses=accesses,final_DAIF=hex(arch.daif),output_extent=dict(address=hex(guard.GUARD),size=8,
                initialized_by='target writes only')),indent=2)+'\n')
    oracle=nid.original_with_daif(bus,arch,initial,ram,frame_json(frame),dict(bus.bytes),accesses,daif)
    assert not frame.error and frame.pc==guard.RETURN
    actual=bytes(bus.bytes[guard.GUARD+j]for j in range(8));assert actual==record[8:]
    changed={a for a in original_ram.keys()|bus.bytes.keys()if original_ram.get(a)!=bus.bytes.get(a)}
    assert changed==set(range(guard.DATA,guard.DATA+8))|set(range(guard.GUARD,guard.GUARD+8))
    library=C.CDLL(str(out/'reference.so'));library.patchbay_guard_copy.argtypes=[C.c_void_p,C.c_void_p]
    host_record=C.create_string_buffer(record);host_guard=C.create_string_buffer(8)
    assert library.patchbay_guard_copy(host_record,host_guard)==1 and host_guard.raw==actual
    metadata={k:saved[k]for k in('pending_runtime_initializer_frame','pending_NID_submit_frame','pending_slot_publish_frame','inherited_paused_producers')}
    metadata.update(schema=1,source_checkpoint=os.path.relpath(parent/'checkpoint.json',out),reference_kind='checkpoint-relative',
        frame=frame_json(frame),final_DAIF=hex(arch.daif),ram_overlay=pack_overlay({},bus.bytes),writeback_value_ABI=transfer,
        guard_published=True,native_guard_known=False,runtime_allocator_resumed=False,AP_function_source='ap-checkpoint.json')
    (out/'checkpoint.json').write_text(json.dumps(metadata,indent=2)+'\n')
    return dict(new_original_instructions=oracle['instructions']+reused_prefix,reused_already_compared_read_prefix=reused_prefix,
        newly_compared_publication_suffix=oracle['instructions'],comparisons=oracle['comparisons'],actual_guard=actual.hex(),
        stop=hex(frame.pc),guard_published=True,original_memcpy_completed=True,independent_C_guard_copy_equal=True,
        pending_allocator_NID_slot_frames_retained=True,original_heap_and_all_existing_RAM_preserved=True,
        runtime_allocator_resumed=False,writeback_value_ABI=transfer)


def run(parent,output,payload,artifact_root,base_map,entropy_hex=None,selector_hex=None):
    output.mkdir(parents=True,exist_ok=True);assert not(output/'checks.json').exists(),'completed function input already passed'
    entropy=bytes.fromhex(entropy_hex)if entropy_hex is not None else None
    selector=bytes.fromhex(selector_hex)if selector_hex is not None else None
    assert entropy is None or len(entropy)==8;assert selector is None or len(selector)==1
    source=build(parent,output)
    saved=json.loads((output/'ap-checkpoint.json').read_text())if(output/'ap-checkpoint.json').exists()else fresh(source)
    state=saved if saved['handler_returned']else ap_execute(source,saved,entropy,selector,output)
    if not state['handler_returned']:
        print(json.dumps(dict(status='PAUSED_EXPLICIT_ENTROPY_INPUT',required=state['required'],new_original_instructions=state['stages'][-1]['new_original_instructions'])));return
    if(output/'ap-checks.json').exists():
        comparison=json.loads((output/'ap-checks.json').read_text());memory=unpack(state['ram_overlay']);record=bytes(memory[RECORD+j]for j in range(16))
    else:
        record,comparison=compare_C(state,output);(output/'ap-checks.json').write_text(json.dumps(comparison,indent=2)+'\n')
    firmware=firmware_continue(payload,artifact_root,parent,base_map,record,output)
    report=dict(status='PASS',AP_original_instructions=state['original_instructions'],AP_original_stages=[s['new_original_instructions']for s in state['stages']],
        AP_service_calls=len(state['services']),AP_comparison=comparison,firmware_continuation=firmware,
        entropy_origin='synthetic-entropy/non-native',native_PRNG_or_guard_known=False,
        PAC_abstraction=source['PAC_abstraction'],OSData_objects='finite service handles, no native allocator claim',
        native_transport_executed=False,old2_14_128_2954_inputs_reexecuted=False)
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('parent','output','payload','artifact-root','base-map'):parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--entropy-hex');parser.add_argument('--selector-hex');run(**vars(parser.parse_args()))
