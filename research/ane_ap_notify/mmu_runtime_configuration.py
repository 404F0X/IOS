"""Resume the reset machine's owned allocation through configuration/VM."""
from __future__ import annotations
import argparse,json,struct,types
from pathlib import Path
import mmu_runtime_heap as prior
import config_native_chain as config

boot,pool=prior.boot,prior.pool
EXTRA=config.EXTRA+config.native.NATIVE+((0x323c4,0x3273c),(0x1cb34,0x1cf40),(0x7bd8,0x7c40),
                                        (0x93ac8,0x93b4c),(0x93bec,0x93ca8),(0x9f688,0x9f6f4),(0xa5874,0xa5884),
                                        (0x2a458,0x2a52c),(0x28ccc,0x28d78),(0x1d88c,0x1d940),(0x9eb80,0x9ec20),
                                        (0x83c8,0x84b8),(0x2c644,0x2c890),(0x3b5a8,0x3b640),
                                        (0x3b2c4,0x3b468),(0x93db8,0x93f10),(0x2ce30,0x2cee8),(0x2cf74,0x2d068),
                                        (0x95d0c,0x95d2c),(0x84b8,0x8548),(0x93f10,0x93f4c),(0x955bc,0x95650),
                                        (0x96afc,0x96b84),(0xa0224,0xa0390),(0x96c00,0x96c14),(0x8548,0x85a4),
                                        (0x9e124,0x9ea8c),(0x96ba8,0x96c00),(0x9cd18,0x9cee4),(0x9d288,0x9d520),
                                        (0x99d70,0x99f30),(0x95fb0,0x961d4))
PHASES=(('actual-config-wrapper-and-base',0x1cb6c),
        ('actual-config-fields-and-VM',0x1cc28),
        ('actual-config-constructor-return',0x7bc8),
        ('actual-config-wrapper-before-thread-factory',0x7c14))
Architecture=prior.prior.prior.Architecture


def build(args):
    shared=config.native.heap.shared_tail_windows(args.payload,EXTRA)
    return types.FunctionType(prior.build.__code__,dict(vars(prior),EXTRA=prior.EXTRA+EXTRA+shared))(args)


def snapshot(bus,arch,frame,**extra):
    if hasattr(bus,'device_io'):
        assert 'device_io'not in extra,'Device state must come from this Bus'
        extra['device_io']=bus.device_io.state()
    return prior.snapshot(bus,arch,frame,**extra)


def restore_checkpoint(payload,artifact_root,directory,stage=None,port_factory=None):
    saved,bus,arch,frame,engine=prior.restore_checkpoint(payload,artifact_root,directory,stage)
    bus.initialized_data=tuple(map(tuple,saved['file_data_ranges']))
    import mmu_runtime_io as io
    if 'device_io'in saved:io.restore(bus,saved['device_io'],port_factory)
    else:io.install(bus)
    return saved,bus,arch,frame,engine


def admit_constant(args,source,bus,arch,frame,raw,image):
    """Actual8B vtable/one authorized address-table slot, relocation-free."""
    if not args.cold_file_constants or frame.error!=1:return None
    address=int(frame.detail);owners=[s for s in pool.image_sections(raw)if
        s['name']=='__const'and int(s['address'],16)<=address<address+8<=int(s['address'],16)+int(s['size'],16)]
    if len(owners)!=1:return None
    instruction=next(boot.Cs(boot.CS_ARCH_ARM64,0).disasm(bus.code[frame.pc],frame.pc))
    literal=instruction.mnemonic=='ldr'and instruction.op_str.startswith('x')and '['not in instruction.op_str
    if literal:
        if(frame.pc,address)not in((0x8500,0xd8898),(0x852c,0xd88a0)):return None
        assert int(instruction.op_str.split('#',1)[1],16)==address
        operand=['x0'];base=address;offset=0
    elif instruction.mnemonic=='ldr'and instruction.op_str.startswith('x')and '['in instruction.op_str:
        operand=instruction.op_str.split('[',1)[1].split(']',1)[0].split(',')
    else:return None
    address_table=(frame.pc,address,instruction.op_str)==(0x955f4,0xd8838,'x21, [x9, w8, uxtw #3]')
    if not address_table and(len(operand)>2 or(len(operand)>1 and not operand[1].strip().startswith('#'))):return None
    if not literal:
        register=int(operand[0].strip()[1:]);base=int(frame.x[register])
        offset=((int(frame.x[8])&0xffffffff)<<3)if address_table else int(operand[1].strip().lstrip('#'),0)if len(operand)>1 else 0
    if base+offset!=address:return None
    writers=[]
    for name in source['configuration_stages']:
        target=pool.read(args.output/(name+'.json.gz'))
        for row in target['accesses']:
            if row[0]!='w':continue
            data=bytes.fromhex(row[4])
            for index in range(0,len(data)-7,8):
                if int.from_bytes(data[index:index+8],'little')==base:
                    writers.append(dict(pc=hex(row[1]),object_field=hex(row[2]+index),vptr=hex(base),bytes=data[index:index+8].hex()))
    if literal:
        writers=[dict(pc=hex(frame.pc),instruction=bus.code[frame.pc].hex(),operation=instruction.op_str,
            actual_strict_read=True,points_to_object_bytes_admitted=False)]
    elif address_table:
        assert base==0xd8820 and(frame.x[8]&0xffffffff)==3
        assert next(boot.Cs(boot.CS_ARCH_ARM64,0).disasm(bus.code[0x955ec],0x955ec)).op_str=='x9, #0xd8820'
        producers={0x84a4,0x84ac,0x955cc,0x955ec};executed=set()
        for name in source['configuration_stages']:
            executed.update(r[1]for r in pool.read(args.output/(name+'.json.gz'))['accesses']
                if r[0]=='r'and r[1]==r[2]and r[3]==4)
        assert producers<=executed
        writers=[dict(pc='0x955ec',instruction=bus.code[0x955ec].hex(),operation='ADR X9,d8820',
            index_writer='955cc SUB W8,W1,#1',caller='84a4 MOV W1,#4;84ac BL955bc',index=3,scale=8,
            actual_producer_words=[[hex(pc),bus.code[pc].hex()]for pc in sorted(producers)])]
    else:assert writers,('vtable source was not produced on this Bus',hex(base))
    # Parse the actual declaration, rather than inferring relocation status
    # from the pointer value. Reject dyld fixup/relocation command families.
    position=32;commands=[];relocations=None;section=owners[0]
    for _ in range(struct.unpack_from('<I',raw,16)[0]):
        command,size=struct.unpack_from('<II',raw,position);commands.append(hex(command))
        assert command not in(0xb,0x22,0x80000022,0x80000034),'dyld/dynamic relocations need a separate loader source'
        if command==0x19:
            for j in range(struct.unpack_from('<I',raw,position+64)[0]):
                sec=position+72+j*80;va=struct.unpack_from('<Q',raw,sec+32)[0]
                if va==int(section['address'],16):relocations=struct.unpack_from('<II',raw,sec+56)
        position+=size
    assert relocations is not None and relocations[1]==0
    before=arch.state();pa=bus.translate(address,'r')
    assert bus.translate(address+7,'r')==pa+7 and pa==bus.data_delta+address
    # A target write always retains its destination in bytes. Absent overlay
    # bytes therefore establish that no same-Bus writer has replaced this slot.
    assert not any(pa+j in bus.bytes for j in range(8))
    data=pool.read_va(raw,image['segments'],address,8)
    record=dict(role='EXPLICIT_COLD_FILE_CONSTANT_READ_INPUT',native_observation=False,
        pc=hex(frame.pc),instruction=bus.code[frame.pc].hex(),operands=instruction.op_str,
        VA=hex(address),PA=hex(pa),size=8,fileoff=hex(section['fileoff']+address-int(section['address'],16)),
        data=data.hex(),value=hex(int.from_bytes(data,'little')),section=section,
        section_relocation_offset=hex(relocations[0]),section_relocation_count=relocations[1],
        MachO_commands=commands,vptr_writers=writers,prior_RAM_bytes=0,
        source_kind='actual readonly literal address slot'if literal else'actual ADR/indexed readonly address table'if address_table else'actual published vtable')
    bus.initialized_data=bus.initialized_data+((pa,pa+8),)
    assert arch.state()==before and bus.physical(pa,8)==data
    source.setdefault('configuration_constant_inputs',[]).append(record);source['file_data_ranges']=bus.initialized_data
    pool.write(args.output/('cold-constant-'+hex(address)[2:]+'.json.gz'),snapshot(bus,arch,frame,admission=record))
    pool.write(args.output/'source.json',source)
    return address


def admit_heap_backing(args,source,bus,arch,frame):
    """Storage for the exact extent already registered by the real caller."""
    if not args.raw_runtime_heap or(frame.pc,frame.error,frame.x[30])!=(0x936a8,1,0x9a0e8):return None
    assert frame.x[1]==0 and frame.x[2]==0x18
    read=lambda va,n:int.from_bytes(bus.physical(bus.translate(va,'r'),n),'little')
    context=int(frame.x[20]);count=read(context+0x80,8)
    assert 0<count<=8 and context in(0x50ad40,read(0x50a408,8))
    records=[(read(context+16*j,8),read(context+16*j+8,8))for j in range(count)]
    matches=[(a,n)for a,n in records if a<=frame.detail<a+n]
    assert len(matches)==1
    start,size=matches[0];end=start+size
    assert frame.x[21]==start and frame.detail==end-0x20
    # These bounds were consumed by83c8/3b5a8 and mapped by the original VM.
    # The top is the explicitly unpatched image template, not live capacity.
    physical_start=(0x50c0d0+0x3fff)&~0x3fff;physical_end=read(0xd9cd0,8)&~0x3fff
    assert 0x2000000000+physical_start<=start<end<=0x2000000000+physical_end
    before=arch.state();added={};pages=[]
    for va in range(start,end,0x4000):
        pa=bus.translate(va,'w');assert bus.translate(va+0x3fff,'w')==pa+0x3fff
        assert pa==va-0x2000000000
        table=arch.values['ttbr0_el1'];chain=[]
        for level,shift in enumerate((36,25,14)):
            slot=table+8*((va>>shift)&(15 if level==0 else 2047))
            descriptor=int.from_bytes(bus.physical(slot,8),'little');assert descriptor&3==3
            chain.append(dict(slot=hex(slot),descriptor=hex(descriptor)))
            table=descriptor&0x0000ffffffffc000
        attr=(arch.values['mair_el1']>>(8*((descriptor>>2)&7)))&255
        assert attr>>4 and attr&15,'only explicit Normal memory backing'
        pages.append(dict(VA=hex(va),PA=hex(pa),MAIR=hex(attr),walk=chain))
        for j in range(0x4000):
            if pa+j not in bus.bytes:added[pa+j]=0xcc
    assert added
    record=dict(role='EXPLICIT_RAW_NORMAL_HEAP_STORAGE',native_capacity_observation=False,
        pc=hex(frame.pc),instruction=bus.code[frame.pc].hex(),heap_context=hex(context),
        VA=hex(start),size=size,physical_start=hex(start-0x2000000000),
        admitted_bytes=len(added),retained_bytes=size-len(added),poison='cc',zero_input_bytes=0,
        registered_extent_records=[[hex(a),hex(n)]for a,n in records],pages=pages,
        original_callers='83c8->2c644->3b5a8/3b2c4;93db8->'+('9f2ac->99f98'if context==0x50ad40 else'99f98'),
        upper_bound_source='unpatched same-image DATA d9cd0 copied from a83d0; not a live loader capacity')
    bus.bytes.update(added);assert arch.state()==before
    source.setdefault('configuration_backing_inputs',[]).append(record)
    source['new_RAM_inputs']=len(source['configuration_backing_inputs'])
    pool.write(args.output/('raw-heap-backing-'+hex(start)[2:]+'.json.gz'),snapshot(bus,arch,frame,admission=record))
    pool.write(args.output/'source.json',source)
    return start


def admit_input(args,source,bus,arch,frame,raw,image):
    address=admit_constant(args,source,bus,arch,frame,raw,image)
    if address is not None:return'constant-'+hex(address)[2:]
    address=admit_heap_backing(args,source,bus,arch,frame)
    if address is not None:return'backing-'+hex(address)[2:]
    return None


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    if args.bind_only:
        binding,directory=build(args)
        pool.write(args.output/'bound-words.json',dict(words=binding[1],guest_instructions=0,parent_restored=False))
        print(json.dumps(dict(status='BOUND_ONLY_PARENT_NOT_EXECUTED',words=len(binding[0]))));return
    checked=pool.read(args.parent/'checks.json');assert checked['status'].startswith('PASS'),checked['status']
    if not args.resume:
        assert not(args.output/'checkpoint.json.gz').exists(),'saved stages must not replay'
        pool.write(args.output/'experiment.json',dict(
            hypothesis='the actual reset-owned7b84 allocation continues complete1cb34/base and VM constructors using only its own allocator/registry/MMU state',
            expected='real configuration/VM publication, complete constructor and caller continuation or first strict native input',
            parent_guest_replay=0,new_RAM_inputs=0,new_architecture_inputs=0,allocation_return_services=0,
            reference='reuse existing configuration/base/allocator code and C algorithms; no reference Bus RAM or receiver'))
    binding,directory=build(args);code,words,raw,image=binding
    parent,bus,oldarch,frame,_=restore_checkpoint(args.payload,args.artifact_root,args.output if args.resume else args.parent)
    aidr_boundary=(frame.pc,frame.error,frame.detail)==(0x9e2ac,3,0xd53900e8)
    if args.resume and aidr_boundary and args.aidr is None:
        print(json.dumps(dict(status='STRICT_AIDR_INPUT_REQUIRED',pc=hex(frame.pc),error=int(frame.error),guest_instructions=0)));return
    if args.resume:assert frame.error==2 or((args.cold_file_constants or args.raw_runtime_heap)and frame.error==1)or(aidr_boundary and args.aidr is not None),'resume only code or explicit file/storage/architecture boundaries'
    else:assert(frame.pc,frame.error)==(0x7b84,0)
    assert all(code[a]==word for a,word in bus.code.items())
    arch=Architecture(words);arch.restore(oldarch.state());arch.bus=bus;bus.arch=arch;bus.code=code
    source=pool.read((args.output if args.resume else args.parent)/'source.json')
    if args.aidr is not None:
        assert 0<=args.aidr<1<<64,'explicit uint64 AIDR required'
        if 'aidr_el1'in arch.inputs:assert arch.inputs['aidr_el1']==args.aidr
        else:
            assert aidr_boundary,'first AIDR declaration requires the saved actual strict read'
            arch.inputs['aidr_el1']=args.aidr
            source['configuration_AIDR_input']=dict(value=hex(args.aidr),native_observation=False,
                source='explicit CLI --aidr; retained non-native same-reset CPU branch',
                strict_target=source['configuration_stages'][-1],pc='0x9e2ac',
                consumers=['9e2ac..2b8 -> da416 = bool(AIDR & c)','9e2bc..2c8 -> da4f6 = bool(AIDR & c)'])
            pool.write(args.output/'AIDR-input-admitted.json.gz',snapshot(bus,arch,frame,admission=source['configuration_AIDR_input']))
    stages=source.get('configuration_stages',[]);phase=source.get('configuration_phase',0)
    source.update(words=words,same_machine_parent=str(args.parent.resolve()),configuration_stages=stages,
        configuration_added_windows=[[hex(a),hex(b)]for a,b in EXTRA],parent_guest_replay=0,
        new_RAM_inputs=len(source.get('configuration_backing_inputs',[])),new_architecture_inputs=int('configuration_AIDR_input'in source),allocation_return_services=0)
    if not args.resume:source['configuration_receiver']=hex(int(frame.x[0]))
    pool.write(args.output/'source.json',source)
    abi=pool.load_abi(args.artifact_root);engine=abi.Native(bus,arch,frame,directory/'map.so')
    admission=admit_input(args,source,bus,arch,frame,raw,image)if args.resume and frame.error==1 else None
    if args.resume and frame.error==1:assert admission is not None,'this input is not an admissible file constant or raw heap storage'
    while phase<len(PHASES):
        label,boundary=PHASES[phase]
        suffix='aidr-'+hex(args.aidr)[2:]if aidr_boundary and args.aidr is not None else'code-'+hex(int(frame.pc))[2:]
        name=label if label not in stages else label+('-'+admission if admission is not None else'-'+suffix)
        assert name not in stages,'completed target must not replay'
        initial=pool.frame_json(frame);ram=pool.pack_overlay({},bus.bytes);before=arch.state()
        before.update(mmio_writes=list(bus.mmio_writes),fetches=bus.fetches,walk_count=bus.walk_count)
        bus.accesses=[];frame.error=frame.detail=0;outcome=engine.run(boundary)
        target=snapshot(bus,arch,frame,initial_frame=initial,initial_ram=ram,initial_architecture=before,
            result=outcome,accesses=list(bus.accesses),configuration_phase=phase)
        pool.write(args.output/(name+'.json.gz'),target);stages.append(name)
        aidr_boundary=False
        if not frame.error and boundary is not None:
            assert frame.pc==boundary
            phase+=1
        source['configuration_phase']=phase;pool.write(args.output/'source.json',source)
        pool.write(args.output/'checkpoint.json.gz',snapshot(bus,arch,frame,last_stage=name))
        if frame.error:
            admission=admit_input(args,source,bus,arch,frame,raw,image)
            if admission is not None:continue
            break
        admission=None
        if boundary is None:break
    report=dict(status='TARGET_STORED',pending=dict(pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail)),
        parent_status=checked['status'],parent_guest_replay=0,new_RAM_inputs=len(source.get('configuration_backing_inputs',[])),new_architecture_inputs=int('configuration_AIDR_input'in source),
        new_bound_words=len(set(code)-{int(r[0],16)for r in pool.read(args.parent/'source.json')['words']}),
        configuration=source['configuration_receiver'],configuration_phase=phase,stages=stages)
    report['cold_file_constant_input_bytes']=sum(row['size']for row in source.get('configuration_constant_inputs',[]))
    report['raw_heap_backing_input_bytes']=sum(row['admitted_bytes']for row in source.get('configuration_backing_inputs',[]))
    pool.write(args.output/'checkpoint.json.gz',snapshot(bus,arch,frame,check=report));pool.write(args.output/'checks.json',report)
    print(json.dumps(report,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for key,default in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),('artifact-root','../recovered-artifacts'),
        ('parent','../../ane-mmu-runtime-heap'),('base-map','../../ane-target-task/dma-map'),('output','../../ane-mmu-runtime-configuration')]:p.add_argument('--'+key,type=Path,default=Path(default))
    p.add_argument('--resume',action='store_true');p.add_argument('--bind-only',action='store_true')
    p.add_argument('--cold-file-constants',action='store_true',help='explicit same-image relocation-free actual readonly8B slots, each actual strict Frame saved')
    p.add_argument('--raw-runtime-heap',action='store_true',help='explicit CC raw Normal storage for actual newly registered heap extents, not native capacity')
    p.add_argument('--aidr',type=lambda v:int(v,0),default=None,help='explicit non-native AIDR_EL1; omitted leaves the original read strict')
    run(p.parse_args())
