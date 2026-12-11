"""Exact key writer and a finite OSSymbol service branch for AVD resources."""
from __future__ import annotations
import argparse,copy,ctypes as C,json,subprocess
from pathlib import Path
from community_provider import Image,B
from community_packet import execute,IA
from community_irq_copy import sign
from accessor import blend
from subrange_memory import ConstructorBus,body,number_at
from device_memory_publish import PublishState,KEY,ARRAY,VTABLE
from device_memory_segments import raw_target,frame_at

SYMBOL=0x620000
META=B+0xABA1968
COUNTER=META+0x24
LITERAL=B+0x70A368D
RETURN=0x7FFF9A00

class RegistryState(PublishState):
    def store(self,address,width,value,pc):
        if (SYMBOL<=address and address+width<=SYMBOL+0x20 or
            0x766000<=address and address+width<=0x767000 or
            address==COUNTER and width==4 or address==KEY and width==8):
            encoded=(value&((1<<(width*8))-1)).to_bytes(width,'little')
            self.memory.update({address+j:v for j,v in enumerate(encoded)})
            self.trace.append(dict(op='store',pc=pc,address=address,width=width,
                value=int.from_bytes(encoded,'little')))
        else:super().store(address,width,value,pc)

def put(state,address,value,width):
    for j,v in enumerate(value.to_bytes(width,'little')):state.memory[address+j]=v

def run(args):
    out=args.output;out.mkdir(parents=True,exist_ok=True)
    if not(out/'experiment.json').exists():raise RuntimeError('write experiment.json before new execution')
    previous=json.loads(args.previous.read_text());base=previous['frame']
    assert base['pc']==B+0x85F4418
    (out/'preserved-native-publication-stop.json').write_text(json.dumps(previous,indent=2)+'\n')
    bind=json.loads(args.bindings.read_text())
    state=RegistryState({r['address']:r['value']for r in previous['memory']},bytes.fromhex(bind['jump_table']))
    code={r['pc']:bytes.fromhex(r['bytes'])for r in bind['code']}
    for file in (args.sub_bindings,args.publish_bindings):
        source=json.loads(file.read_text());code.update({r['pc']:bytes.fromhex(r['bytes'])for r in source['new_words']})
    image=Image(args.kernel);words=[]
    for a,z in ((0x861A574,0x861A588),(0x85C17B0,0x85C18FC),
                (0x85C0828,0x85C08F0),(0x7FC0A50,0x7FC0B2C),
                (0x85BFE60,0x85BFEF8),(0x85C0BAC,0x85C0C1C),
                (0x85F4418,0x85F4448),(0x85FB120,0x85FB358),
                (0x8582724,0x8582734),(0x867B1AC,0x867B1D4),(0x85BE548,0x85BE570)):
        for row in image.window(a,z):code[row['pc']]=bytes.fromhex(row['bytes']);words.append(row)
    for a in (SYMBOL,0x766000,B+0xABA1000,B+0xABA2000,B+0x7A92000,0):code[a]=code.get(a,b'')
    literal=image.read(LITERAL,15);assert literal==b'IODeviceMemory\0'
    for j,v in enumerate(literal):state.memory[LITERAL+j]=v
    assert all(KEY+j not in state.memory for j in range(8))
    fixup=image.fixup(VTABLE+0x38)
    assert(fixup['target'],fixup['diversity'])==(B+0x8582724,0xFFFC)
    put(state,fixup['field'],sign(fixup['target'],blend(fixup['field'],fixup['diversity']),IA),8)
    registry_fixup=image.fixup(B+0x7A94768)
    assert(registry_fixup['target'],registry_fixup['diversity'],registry_fixup['auth'])==(B+0x85FB120,0x4578,1)
    string_fixup=image.fixup(B+0x7A92AD0+0xA8)
    assert(string_fixup['target'],string_fixup['diversity'])==(B+0x85BE548,0x2987)
    put(state,string_fixup['field'],sign(string_fixup['target'],blend(string_fixup['field'],0x2987),IA),8)
    # Check actual symbol class metadata and init ownership without instantiating it.
    assert image.fixup(B+0x7A92AD0+0x38)['target']==B+0x85BFE60
    assert image.read(B+0x70A6AEF,9)==b'OSSymbol\0'
    cases=[];services=[]
    def save(name,frame,result,abi):
        result.update(incoming_frame=frame,component_abi=abi,accesses=copy.deepcopy(state.trace),
            memory=[dict(address=a,value=v)for a,v in sorted(state.memory.items())])
        (out/(name+'.json')).write_text(json.dumps(result,indent=2)+'\n')
        cases.append(dict(name=name,retired_instructions=result['retired_instructions'],stop=result['stop']))
        return result
    def call(name,frame,abi,boundary=RETURN,raw=False):
        checkpoint=out/(name+'.json')
        if checkpoint.exists():
            cached=json.loads(checkpoint.read_text())
            if (cached.get('incoming_frame')==frame and cached.get('component_abi')==abi
                    and cached['stop']['kind']!='unicorn_error'):
                for event in cached['accesses']:
                    if event['op']=='store':
                        put(state,event['address'],event['value'],event['width'])
                cases.append(dict(name=name,retired_instructions=cached['retired_instructions'],stop=cached['stop']))
                return cached
        state.trace=[]
        result=raw_target(code,frame,state,boundary=boundary)if raw else execute(
            code,frame,ConstructorBus(state),boundaries=(boundary,))
        return save(name,frame,result,abi)
    def fresh(pc,assign):
        f=frame_at(base,B+pc,assign,sp=0x766E00);f['x'][30]=RETURN;return f
    def function_return(frame,value,service):
        f=copy.deepcopy(frame);f['pc']=f['x'][30];f['x'][0]=value
        services.append(dict(service=service,callee_entry=frame['pc'],caller_return=f['pc'],result=value))
        return f
    # Original writer->function call. Boundary prevents the accepted old strlen case replay.
    writer=call('actual-global-writer-call',fresh(0x861A574,{}),
        dict(provenance='ACTUAL_IOSERVICE_INITIALIZE_KEY_CALL'),boundary=B+0x85C17B0)
    length=call('symbol-call-to-bounded-length',copy.deepcopy(writer['frame']),
        dict(provenance='NEW_SYMBOL_FUNCTION_FRAME'),boundary=B+0x7FC6820)
    request=length['frame'];assert request['x'][0]==LITERAL and request['x'][1]==0x3FFFE
    strlen_result=len(literal.split(b'\0',1)[0]);assert strlen_result==14
    pool=call('actual-symbol-caller-find-request',function_return(request,strlen_result,'finite_readonly_strnlen'),
        dict(provenance='READONLY_BOUNDED_LENGTH_SERVICE',string=LITERAL,length=strlen_result),boundary=B+0x85C0828)
    assert pool['frame']['x'][:3]==[B+0xABF7878,LITERAL,14]
    native_find=call('native-find-thread-smr-stop',copy.deepcopy(pool['frame']),
        dict(provenance='REAL_FINDSYMBOL_ON_INHERITED_FUNCTIONAL_GUARD',pool_runtime='absent'),raw=True)
    assert native_find['stop']['kind']=='system_register'and native_find['stop']['pc']==B+0x85C08EC
    # Finite empty intern service, no native SMR table state injected.
    no_copy=call('finite-empty-pool-caller',function_return(pool['frame'],0,'finite_empty_pool_find'),
        dict(provenance='FINITE_EMPTY_POOL_SERVICE',native_pool='retained at thread/SMR stop'))
    assert no_copy['stop']==dict(kind='memory',pc=B+0x85C1824,address=B+0x7A92E04,width=4,first_missing=B+0x7A92E04)
    policy=copy.deepcopy(no_copy['frame']);policy['pc']=B+0x85C1830
    meta=call('nonpermanent-symbol-allocation-request',policy,dict(
        provenance='EXPLICIT_POST_PERMANENCE_CLASSIFICATION_ABI',permanent=False,native_rorgn_policy='absent'))
    assert meta['stop']==dict(kind='memory',pc=B+0x85C1880,address=META,width=8,first_missing=META)
    allocation_input=fresh(0x85BFE90,{0:META});allocation_input['sp']=0x766B00
    alloc=call('native-symbol-zone-stop',allocation_input,dict(
        provenance='ACTUAL_SYMBOL_METACLASS_ALLOC_METHOD',native_zone='absent'))
    assert alloc['stop']==dict(kind='memory',pc=B+0x85BFEA0,address=B+0x7A92A78,width=8,first_missing=B+0x7A92A78)
    # Own new zero object; target constructor signs and stores the real vptr.
    assert all(SYMBOL+j not in state.memory for j in range(32))
    for j in range(32):state.memory[SYMBOL+j]=0
    constructor=copy.deepcopy(alloc['frame']);constructor['pc']=B+0x85BFEB0;constructor['x'][0]=SYMBOL
    prefix=call('fresh-symbol-constructor-prefix',constructor,dict(
        provenance='NEW_POSTALLOCATION_OSSYMBOL',address=SYMBOL,size=32,zero=True))
    assert prefix['stop']['pc']==B+0x85BFEE0 and prefix['stop']['kind']=='memory'
    put(state,COUNTER,1,4)
    complete=call('fresh-symbol-constructor-complete',copy.deepcopy(prefix['frame']),dict(
        provenance='EXPLICIT_COMPONENT_COUNTER_ABI',counter=COUNTER,initial=1,native_history='absent'))
    assert complete['stop']==dict(kind='component_boundary',pc=RETURN)
    filled=copy.deepcopy(meta['frame']);filled['pc']=B+0x85C18A4;filled['x'][0]=SYMBOL
    fields=call('actual-nocopy-symbol-fields',filled,dict(
        provenance='POSTALLOCATION_RETURN_TO_ACTUAL_NOCOPY_CALLER',symbol=SYMBOL,
        native_allocator_return='absent',string=LITERAL,length_from='finite_readonly_strnlen'),boundary=B+0x85C0BAC)
    assert fields['stop']==dict(kind='component_boundary',pc=B+0x85C0BAC)
    assert number_at(state,SYMBOL+12,4)==(15<<14)|1
    insert=call('native-pool-insert-zone-stop',copy.deepcopy(fields['frame']),dict(
        provenance='ACTUAL_INSERTSYMBOL_ENTRY',native_zone_logging='absent'))
    assert insert['stop']==dict(kind='memory',pc=B+0x85C0BE4,address=B+0x7A92A78,width=8,first_missing=B+0x7A92A78)
    tagged=copy.deepcopy(insert['frame']);tagged['pc']=B+0x85C0BF0
    tag=call('actual-symbol-hashed-flag-to-lock-stop',tagged,dict(
        provenance='EXPLICIT_POST_ZONE_LOG_COMPONENT',zone_logging='unimplemented; separate original Frame retained'),raw=True)
    assert tag['stop']['kind']=='system_register'and tag['stop']['pc']==B+0x85C0C18
    assert number_at(state,SYMBOL+12,4)==(15<<14)|3
    # In-memory finite service owns only this local dictionary; it writes no native pool bytes.
    finite_pool={literal[:-1].decode():SYMBOL}
    insert_return=function_return(fields['frame'],0,'finite_single_symbol_insert')
    services[-1].update(key=literal[:-1].decode(),symbol=SYMBOL,table=finite_pool,
        native_insert='not completed; thread/SMR stop retained',object_fields='actual-target-produced')
    global_store=call('actual-symbol-return-and-global-store',insert_return,dict(
        provenance='FINITE_POOL_SERVICE_RETURN_TO_REAL_SYMBOL_CALLER',finite_pool=finite_pool,
        native_pool='absent'),boundary=B+0x861A588)
    assert global_store['stop']==dict(kind='component_boundary',pc=B+0x861A588)
    assert number_at(state,KEY,8)==SYMBOL
    assert any(e['op']=='store'and e['pc']==B+0x861A584 and e['address']==KEY for e in global_store['accesses'])
    consumer=call('actual-dt-key-consumer-registry-stop',copy.deepcopy(base),dict(
        provenance='EXACT_PREVIOUS_PENDING_DT_FRAME_WITH_NEW_TARGET_WRITTEN_KEY',key=SYMBOL,
        key_origin='actual-symbol-return-and-global-store.json',native_registry_receiver='absent'),raw=True)
    assert consumer['stop']==dict(kind='memory',pc=B+0x85F441C,address=0,width=8,first_missing=0)
    assert consumer['frame']['x'][1]==SYMBOL and consumer['frame']['x'][22]==ARRAY
    # Actual base method as an independent finite method entry. No receiver object/vptr supplied.
    setter=call('actual-registry-setproperty-entry',fresh(0x85FB120,{0:0,1:SYMBOL,2:ARRAY}),dict(
        provenance='EXPLICIT_BASE_METHOD_ABI',receiver='absent(0)',key=SYMBOL,object=ARRAY,
        class_method_origin='authenticated target +b8/div4578 fixups',native_virtual_dispatch='not completed'),raw=True)
    assert setter['stop']['kind']=='memory'
    getter=call('actual-symbol-virtual-string-consumer',fresh(0x867B1AC,{1:SYMBOL}),dict(
        provenance='FINITE_METHOD_ENTRY_AT_TARGET_VIRTUAL_GETCSTRING_CALLSITE',receiver=SYMBOL,
        key_origin='actual-symbol-return-and-global-store.json'),boundary=B+0x867B1D4,raw=True)
    assert getter['stop']==dict(kind='returned',pc=B+0x867B1D4)and getter['frame']['x'][0]==LITERAL
    continuation=copy.deepcopy(consumer)
    continuation['memory']=[dict(address=a,value=v)for a,v in sorted(state.memory.items())]
    continuation['continuation_note']='same component State including the subsequently materialized symbol string getter; pending DT Frame unchanged'
    (out/'publication-continuation.json').write_text(json.dumps(continuation,indent=2)+'\n')
    # Independent source model: packed OSString fields plus actual constructor/refcount.
    so=out/'resource_registry.so';subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
        '-o',str(so),str(Path(__file__).with_suffix('.c'))],check=True)
    lib=C.CDLL(str(so.resolve()));lib.symbol_model.argtypes=[C.POINTER(C.c_uint8),C.c_uint64,C.c_uint64,C.c_uint32]
    model=(C.c_uint8*32)();lib.symbol_model(model,number_at(state,SYMBOL,8),number_at(state,SYMBOL+16,8),14)
    assert bytes(model)==body(state,SYMBOL,32)
    (out/'symbol-object.bin').write_bytes(body(state,SYMBOL,32))
    (out/'services.json').write_text(json.dumps(services,indent=2)+'\n')
    (out/'target-bindings.json').write_text(json.dumps(dict(new_words=words,array_metaclass_fixup=fixup,
        symbol_vtable=B+0x7A92AD0,symbol_string_fixup=string_fixup,registry_setproperty_fixup=registry_fixup,symbol_metaclass=META,writer=B+0x861A584),indent=2)+'\n')
    result=dict(status='PASS_KEY_WRITTEN_AND_CONSUMED_REGISTRY_RECEIVER_MISSING',
        applicable_revision='T8132 21G93/21G101 AP implementation',new_retired_instructions=sum(x['retired_instructions']for x in cases),
        fields=dict(symbol=SYMBOL,size=32,vtable=B+0x7A92AD0,refcount=1,length_including_nul=15,
            flags=3,has_nocopy=True,has_hashed=True,permanent=False,key_global=KEY,key_value=number_at(state,KEY,8)),
        provenance='FRESH_SYMBOL_AND_FINITE_POOL_SERVICE_BRANCH',native_pool_completed=False,
        actual_global_store_pc=B+0x861A584,actual_dt_consumer_pc=B+0x85F4418,
        registry_stop=consumer['stop'],base_method_stop=setter['stop'],registry_property_published=False,
        C_exact_symbol_match=True,actual_authenticated_symbol_string=LITERAL,old_cases_reexecuted=0,components=cases,
        next_dependency='native thread/SMR/pool/zone/metaclass histories; actual IORegistry receiver and collection metaclass ancestry/property-table/lock lifecycle')
    (out/'results.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result,indent=2))

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
    p.add_argument('--previous',type=Path,default=Path('../../avd-device-memory-publish/pending-device-memory-publication.json'))
    p.add_argument('--bindings',type=Path,default=Path('../../avd-device-memory-segments/target-bindings.json'))
    p.add_argument('--sub-bindings',type=Path,default=Path('../../avd-subrange-memory/target-bindings.json'))
    p.add_argument('--publish-bindings',type=Path,default=Path('../../avd-device-memory-publish/target-bindings.json'))
    p.add_argument('--output',type=Path,default=Path('../../avd-resource-registry'));run(p.parse_args())
