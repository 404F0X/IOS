"""Target DT collection append, over the already produced fresh subrange."""
from __future__ import annotations
import argparse,copy,ctypes as C,json,subprocess
from pathlib import Path
from community_provider import Image,B
from community_packet import execute,IA
from community_irq_copy import sign
from accessor import blend
from subrange_memory import SubState,ConstructorBus,body,number_at
from device_memory_segments import raw_target,frame_at

ARRAY=0x5D0000
STORAGE=0x5E0000
DTREG=0x5F0000
VTABLE=B+0x7A90C18
META=B+0xABA1680
INSTANCE=META+0x24
BYTES=B+0xABA38B8
KEY=B+0xABA23D0
RETURN=0x7FFF9900

class PublishState(SubState):
    def store(self,address,width,value,pc):
        if (ARRAY<=address and address+width<=ARRAY+0x28 or
            STORAGE<=address and address+width<=STORAGE+8 or
            0x765000<=address and address+width<=0x766000 or
            address==INSTANCE and width==4 or address==BYTES and width==8):
            encoded=(value&((1<<(width*8))-1)).to_bytes(width,'little')
            self.memory.update({address+j:v for j,v in enumerate(encoded)})
            self.trace.append(dict(op='store',pc=pc,address=address,width=width,
                value=int.from_bytes(encoded,'little')))
        else:super().store(address,width,value,pc)

def put(state,address,value,width):
    for j,v in enumerate(value.to_bytes(width,'little')):state.memory[address+j]=v

def run(args):
    out=args.output;out.mkdir(parents=True,exist_ok=True)
    saved=json.loads(args.previous.read_text());base=copy.deepcopy(saved['frame'])
    assert base['pc']==B+0x85F4544 and base['x'][0]==0x5B0000
    (out/'preserved-factory-return.json').write_text(json.dumps(saved,indent=2)+'\n')
    bindings=json.loads(args.bindings.read_text())
    state=PublishState({r['address']:r['value']for r in saved['memory']},bytes.fromhex(bindings['jump_table']))
    original_parent=body(state,0x590000,0xB0)
    code={r['pc']:bytes.fromhex(r['bytes'])for r in bindings['code']}
    sub=json.loads(args.sub_bindings.read_text())
    code.update({r['pc']:bytes.fromhex(r['bytes'])for r in sub['new_words']})
    image=Image(args.kernel);new_words=[]
    for a,z in ((0x85F439C,0x85F44F0),(0x85F4544,0x85F454C),
                (0x8582924,0x85829C8),(0x8581DA8,0x8581E60),
                (0x85819EC,0x8581BE4),(0x8582370,0x8582448),
                (0x8584874,0x85848E4),(0x8580B2C,0x8580B5C),
                (0x85808C4,0x8580954),(0x8580774,0x8580848),
                (0x8026C54,0x8026C8C)):
        for r in image.window(a,z):code[r['pc']]=bytes.fromhex(r['bytes']);new_words.append(r)
    for a in (ARRAY,STORAGE,DTREG,0x765000,B+0x7A90000,B+0x7AEF000,
              B+0xABA1000,B+0xABA2000,B+0xABA3000):code[a]=code.get(a,b'')
    fixups=[]
    for table,slot,target,div in ((VTABLE,0xD0,0x8581DA8,0xA292),
            (VTABLE,0xE8,0x8581BB0,0xC302),(VTABLE,0xF0,0x85819EC,0x354B),
            (VTABLE,0xB0,0x8582370,0x19C2),
            (B+0x7A9B080,0x48,0x85808F4,0x5635),
            (B+0x7A9B080,0x28,0x8580B2C,0x3A87),
            (B+0x7A9B080,0x50,0x85808C4,0xBE60),
            (B+0x7A9B080,0x58,0x8580774,0x32E5)):
        f=image.fixup(table+slot)
        assert(f['target'],f['diversity'],f['auth'],f['key'],f['addrdiv'])==(B+target,div,1,0,1)
        put(state,table+slot,sign(B+target,blend(table+slot,div),IA),8);fixups.append(f)
    meta=image.fixup(VTABLE+0x38);assert meta['target']==B+0x8582724
    stages=[]
    def save(name,incoming,result,abi):
        result.update(incoming_frame=incoming,component_abi=abi,
            accesses=copy.deepcopy(state.trace),
            memory=[dict(address=a,value=v)for a,v in sorted(state.memory.items())])
        (out/(name+'.json')).write_text(json.dumps(result,indent=2)+'\n')
        stages.append(dict(name=name,retired_instructions=result['retired_instructions'],stop=result['stop']))
        return result
    def call(name,incoming,abi,*,boundary=RETURN,raw=False):
        state.trace=[]
        result=raw_target(code,incoming,state,boundary=boundary)if raw else execute(
            code,incoming,ConstructorBus(state),boundaries=(boundary,))
        return save(name,incoming,result,abi)
    def fresh(entry,assignments):
        f=frame_at(base,B+entry,assignments,sp=0x765E00);f['x'][30]=RETURN;return f
    # Exact two successors from the accepted factory return. X22 is not an array.
    native=call('real-factory-successor',copy.deepcopy(base),dict(
        provenance='EXACT_ACCEPTED_FACTORY_RETURN',unproduced_x22=base['x'][22]),boundary=B+0x85F4478)
    assert native['stop']==dict(kind='component_boundary',pc=B+0x85F4478)
    assert native['frame']['x'][26]==0x5B0000
    # Preserve genuine unresolved original collection allocator entry.
    allocation=call('native-array-metaclass-allocation',fresh(0x85F439C,{}),dict(
        provenance='NEW_NATIVE_ARRAY_ALLOCATION_COMPONENT',runtime_metaclass_vptr='absent'))
    assert allocation['stop']==dict(kind='memory',pc=B+0x85F43A4,address=META,width=8,first_missing=META)
    alloc=call('native-array-zone-allocation',fresh(0x8582924,{0:META}),dict(
        provenance='NEW_NATIVE_OSARRAY_ALLOC_COMPONENT',native_zone_cache='absent'))
    assert alloc['stop']==dict(kind='memory',pc=B+0x8582938,address=B+0x7A90D50,width=8,first_missing=B+0x7A90D50)
    # New zero-allocation component; never a return from either native allocator.
    assert all(ARRAY+j not in state.memory for j in range(0x28))
    for j in range(0x28):state.memory[ARRAY+j]=0
    ctor=copy.deepcopy(alloc['frame']);ctor['pc']=B+0x858297C;ctor['x'][0]=ARRAY
    prefix=call('fresh-array-constructor-prefix',ctor,dict(
        provenance='NEW_POSTALLOCATION_OSARRAY',address=ARRAY,size=0x28,zero=True,
        native_allocation_return='absent',entry='actual inline constructor after alloc site'))
    assert prefix['stop']['pc']==B+0x85829AC and prefix['stop']['kind']=='memory'
    assert prefix['stop']['address']==INSTANCE
    # Standalone component statistics, with no native instance-count history.
    put(state,INSTANCE,1,4)
    completed=call('fresh-array-constructor-complete',copy.deepcopy(prefix['frame']),dict(
        provenance='EXPLICIT_COMPONENT_ACCOUNTING_ABI',instance_counter_initial=1,
        counter_address=INSTANCE,native_counter_history='absent'))
    assert completed['stop']==dict(kind='component_boundary',pc=RETURN)
    assert number_at(state,INSTANCE,4)==2 and number_at(state,ARRAY+8,4)==1
    init=call('actual-dt-init-call-to-allocation',fresh(0x85F43D0,{22:ARRAY}),dict(
        provenance='NEW_POSTALLOCATION_ARRAY_AT_REAL_DT_INIT_CALL',receiver=ARRAY,capacity=1),
        boundary=B+0x8026C54)
    assert init['stop']==dict(kind='component_boundary',pc=B+0x8026C54)
    requested=copy.deepcopy(init['frame'])
    assert requested['x'][:4]==[B+0x7AEF3C1,8,0x412C4,0]
    blocked=call('native-storage-allocation',requested,dict(
        provenance='ORIGINAL_BUFFER_ALLOCATOR_ENTRY',native_type_view='absent'))
    assert blocked['stop']==dict(kind='memory',pc=B+0x8026C88,address=B+0x7AEF408,width=4,first_missing=B+0x7AEF408)
    # Native allocator above remains stopped. Apply a separately documented
    # software function ABI to its caller-boundary Frame, not the native callee.
    assert all(STORAGE+j not in state.memory for j in range(8))
    for j in range(8):state.memory[STORAGE+j]=0
    put(state,BYTES,0,8)
    resumed=copy.deepcopy(requested);resumed['pc']=resumed['x'][30]
    resumed['x'][0],resumed['x'][1]=STORAGE,8
    initialized=call('fresh-array-init-complete',resumed,dict(
        provenance='SOFTWARE_ZERO_BUFFER_FUNCTION_ABI',function=B+0x8026C54,
        caller_frame='actual-dt-init-call-to-allocation.json',request_type=B+0x7AEF3C1,
        request_size=8,flags=0x412C4,returned_storage=STORAGE,returned_actual_size=8,
        zero_bytes=8,container_bytes_counter_initial=0,native_allocator_return='absent'),
        boundary=B+0x85F4400)
    assert initialized['stop']==dict(kind='component_boundary',pc=B+0x85F4400)
    assert [number_at(state,ARRAY+i,4)for i in (0xC,0x10,0x14,0x18,0x1C)]==[0,0,0,1,1]
    assert number_at(state,BYTES,8)==8 and number_at(state,STORAGE,8)==0
    init_bytes=body(state,ARRAY,0x28)
    capacity=call('actual-capacity-no-growth',fresh(0x8582370,{0:ARRAY,1:1}),dict(
        provenance='NEW_ARRAY_ENSURE_CAPACITY_1',backing='produced by actual init'),raw=True)
    assert capacity['stop']==dict(kind='returned',pc=RETURN)and capacity['frame']['x'][0]==1
    # Derive only the missing loop scalar ABI from archived target DT fields.
    archive=json.loads(args.archive.read_text())
    nodes=archive['selected_nodes'];parent=nodes['/device-tree/arm-io']['properties']
    address_cells=int.from_bytes(bytes.fromhex(parent['#address-cells']),'little')
    size_cells=int.from_bytes(bytes.fromhex(parent['#size-cells']),'little')
    reg=bytes.fromhex(nodes['/device-tree/arm-io/avd']['properties']['reg'])
    assert (address_cells,size_cells,len(reg))==(2,2,16)
    for j,v in enumerate(reg):state.memory[DTREG+j]=v
    arithmetic=fresh(0x85F4400,{26:address_cells,25:size_cells,24:len(reg)})
    loops=call('actual-dt-resource-count',arithmetic,dict(
        provenance='ARCHIVED_DT_SCALAR_ABI',archive=str(args.archive),
        address_cells=address_cells,size_cells=size_cells,reg_byte_length=len(reg),
        cursor_buffer=DTREG,reg_hex=reg.hex(),live_osdata='absent'),boundary=B+0x85F44D8)
    assert loops['frame']['x'][27:29]==[4,1]
    # Same State, target-produced array and child; splice only the declared
    # collection and archived scalar ABI into the exact factory-return successor.
    tail=copy.deepcopy(native['frame']);tail['x'][22]=ARRAY;tail['x'][23]=DTREG
    tail['x'][27],tail['x'][28]=loops['frame']['x'][27:29]
    inserted=call('real-dt-append-and-release',tail,dict(
        provenance='EXPLICIT_COLLECTION_AND_ARCHIVED_LOOP_ABI_ON_SAVED_DT_TAIL',
        receiver=ARRAY,child=0x5B0000,x22_replaces_unproduced=base['x'][22],
        cells_from='actual-dt-resource-count.json',cursor=DTREG,
        native_registry_x20=tail['x'][20],native_registry_receiver='absent'),
        boundary=B+0x85F44CC,raw=True)
    assert inserted['stop']==dict(kind='returned',pc=B+0x85F44CC)
    assert number_at(state,STORAGE,8)==0x5B0000
    assert number_at(state,ARRAY+0x14,4)==1 and number_at(state,ARRAY+0xC,4)==1
    assert number_at(state,0x5B0008,4)==0x10001
    assert body(state,0x590000,0xB0)==original_parent
    key_stop=call('pending-device-memory-publication',copy.deepcopy(inserted['frame']),dict(
        provenance='ACTUAL_DT_LOOP_AND_PROPERTY_PUBLICATION_TAIL',collection=ARRAY,
        actual_child_pointer=number_at(state,STORAGE,8),key='absent',registry_receiver='absent'),raw=True)
    assert key_stop['stop']==dict(kind='memory',pc=B+0x85F4418,address=KEY,width=8,first_missing=KEY)
    assert key_stop['frame']['x'][23]==DTREG+16 and key_stop['frame']['x'][28]==0
    assert all(KEY+j not in state.memory for j in range(8))
    # Independent readable public-source branch model, only on this new input.
    so=out/'device_memory_publish.so'
    subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(so),
                    str(Path(__file__).with_suffix('.c'))],check=True)
    lib=C.CDLL(str(so.resolve()));P=C.POINTER(C.c_uint8);U=C.c_uint64
    lib.array_model.argtypes=[P,U,U,P,C.POINTER(C.c_uint32)];lib.array_model.restype=C.c_int
    model=(C.c_uint8*0x28)();slot=(C.c_uint8*8)();ref=C.c_uint32(1)
    assert lib.array_model(model,int.from_bytes(init_bytes[:8],'little'),
        int.from_bytes(init_bytes[0x20:0x28],'little'),slot,C.byref(ref))==1
    assert bytes(model)==body(state,ARRAY,0x28)and int.from_bytes(bytes(slot),'little')==0x5B0000
    assert ref.value==number_at(state,0x5B0008,4)
    (out/'array-object.bin').write_bytes(body(state,ARRAY,0x28))
    (out/'array-storage.bin').write_bytes(body(state,STORAGE,8))
    (out/'target-bindings.json').write_text(json.dumps(dict(new_words=new_words,fixups=fixups,
        osarray_metaclass_getter=meta,vtable=VTABLE,metaclass=META),indent=2)+'\n')
    summary=dict(status='PASS_COLLECTION_PRODUCED_KEY_MISSING',applicable_revision='T8132 21G93/21G101 AP implementation',
        collection=dict(address=ARRAY,size=0x28,count=1,capacity=1,increment=1,update_stamp=1,
            storage=STORAGE,element=0x5B0000,child_packed_refcount=0x10001,parent_refcount_unchanged=True),
        native_array_allocation_return='absent',native_registry_receiver='absent',native_symbol='absent',
        pending_publication=key_stop['stop'],old_cases_reexecuted=0,
        new_retired_instructions=sum(r['retired_instructions']for r in stages),components=stages,
        direct_checks=dict(actual_constructor_and_init=True,actual_append_and_retain_release=True,
            actual_capacity_no_growth=True,public_source_C_exact_object_and_slot=True,
            missing_key_remains_absent=True,preserved_original_frame=True),
        next_dependency='real OSSymbol gIODeviceMemoryKey and native IORegistry receiver/property-table lifecycle')
    (out/'results.json').write_text(json.dumps(summary,indent=2)+'\n')
    print(json.dumps(summary,indent=2))

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
    p.add_argument('--previous',type=Path,default=Path('../../avd-subrange-memory/factory-return-to-real-dt-caller.json'))
    p.add_argument('--bindings',type=Path,default=Path('../../avd-device-memory-segments/target-bindings.json'))
    p.add_argument('--sub-bindings',type=Path,default=Path('../../avd-subrange-memory/target-bindings.json'))
    p.add_argument('--archive',type=Path,default=Path('../../avd-device-memory-producer/archived-avd-resources.json'))
    p.add_argument('--output',type=Path,default=Path('../../avd-device-memory-publish'));run(p.parse_args())
