"""Fresh target registry/property lifecycle over the produced AVD collection."""
from __future__ import annotations
import argparse,copy,ctypes as C,json,subprocess,inspect
from pathlib import Path
import unicorn
from unicorn import arm64_const as A
from accessor import NeedInput,blend
from community_packet import IA,registers,authenticate48
from community_irq_copy import IB,DA,sign
from community_provider import Image,B
from resource_registry import RegistryState,SYMBOL,KEY
from device_memory_publish import ARRAY
from subrange_memory import ConstructorBus,body,number_at
from device_memory_segments import raw_target as shared_raw,frame_at,DISASSEMBLER
from community_provider_mapping import function_starts

RECEIVER=0x630000;DICT=0x640000;REGDICT=0x641000
DATA=0x650000;REGDATA=0x651000;EXP=0x660000;LOCK=0x670000;GROUP=0x680000;THREAD=0x690000
SVT=B+0x7A946B0;DVT=B+0x7A912D0;RETURN=0x7FFF9B00
# Reuse the indexed strict executor unchanged except for its two missing PAC
# opcodes. This adapts architecture handling, never guest instruction bytes.
_source=inspect.getsource(shared_raw)
# A component may explicitly select signing keys on its State. Existing States
# have no pac_keys attribute and retain the original IB/DA behavior.
_source=_source.replace("uc=unicorn.Uc(unicorn.UC_ARCH_ARM64,unicorn.UC_MODE_ARM)",
    "pac_keys=getattr(state,'pac_keys',{})\n    uc=unicorn.Uc(unicorn.UC_ARCH_ARM64,unicorn.UC_MODE_ARM)")
assert "pac_keys=getattr(state" in _source
_source=_source.replace("uc.reg_read(A.UC_ARM64_REG_SP),IB)",
    "uc.reg_read(A.UC_ARM64_REG_SP),pac_keys.get('IB',IB))")
assert "pac_keys.get('IB',IB)" in _source
_source=_source.replace("if op=='pacibsp':", "if op=='pacda':\n            setx(word&31,sign(x(word&31),x(word>>5&31),pac_keys.get('DA',DA)));uc.reg_write(A.UC_ARM64_REG_PC,pc+4)\n            events.append(dict(pc=pc,op=op))\n        elif op=='autibsp':\n            try:value=state.authenticate('IB',x(30),uc.reg_read(A.UC_ARM64_REG_SP),pc)\n            except NeedInput as exc:halt(exc.detail);return\n            setx(30,value);uc.reg_write(A.UC_ARM64_REG_PC,pc+4)\n            events.append(dict(pc=pc,op=op,authenticated=True))\n        elif op=='pacibsp':")
assert "op=='pacda'"in _source
exec(compile(_source,'<registry_object shared strict executor adapter>','exec'),globals())

class State(RegistryState):
    def store(self,a,n,v,pc):
        if (0x630000<=a and a+n<=0x6A0000 or 0x767000<=a and a+n<=0x76A000 or
            B+0xABA1600<=a and a+n<=B+0xABA1700 or
            a in (B+0xABA1744,B+0xABA2304,B+0xABA38C0)and n in (4,8)):
            put(self,a,v,n);self.trace.append(dict(op='store',pc=pc,address=a,width=n,value=v&((1<<(n*8))-1)))
        else:super().store(a,n,v,pc)

def put(s,a,v,n):
    s.memory.update({a+j:b for j,b in enumerate((v&((1<<(n*8))-1)).to_bytes(n,'little'))})
def zero(s,a,n):
    assert all(a+j not in s.memory for j in range(n))
    for j in range(n):s.memory[a+j]=0

def run(args):
    out=args.output;out.mkdir(parents=True,exist_ok=True)
    assert(out/'experiment.json').exists()
    old=json.loads(args.previous.read_text());base=old['frame'];assert base['pc']==B+0x85F441C
    (out/'preserved-original-registry-stop.json').write_text(json.dumps(old,indent=2)+'\n')
    bind=json.loads(args.bindings.read_text());s=State({r['address']:r['value']for r in old['memory']},bytes.fromhex(bind['jump_table']))
    code={r['pc']:bytes.fromhex(r['bytes'])for r in bind['code']}
    for p in args.extra_bindings:
        b=json.loads(p.read_text());code.update({r['pc']:bytes.fromhex(r['bytes'])for r in b['new_words']})
    im=Image(args.kernel);rows=[];starts=function_starts(im)
    # Only selected complete methods and constructor/allocation contexts.
    for lo,hi in [(0x8616A68,0x8616B10),(0x8589D3C,0x8589DE0),
            (0x8588EEC,0x8588FA4),(0x8588584,0x85889FC),(0x8587DCC,0x8587E80),
            (0x85FB490,0x85FB810),(0x8582448,0x8582464),(0x8582190,0x85821D8),
            (0x8582290,0x85822AC),(0x85EDF24,0x85EDFC0),(0x857D86C,0x857D8C0),
            (0x85F8AAC,0x85F8CD4),(0x85FA8AC,0x85FA9B0),(0x85FB120,0x85FB358),
            (0x85F441C,0x85F4470),(0x8582724,0x8582734),
            (0x85BFAF8,0x85BFB50),(0x85BFB50,0x85BFB80)]:
        for row in im.window(lo,hi):code[row['pc']]=bytes.fromhex(row['bytes']);rows.append(row)
    for page in [RECEIVER,DICT,REGDICT,DATA,REGDATA,EXP,LOCK,GROUP,THREAD,0x767000,0x768000,0x769000,
                 B+0x7AE4000,B+0x7AE5000,B+0xABA1000,B+0xABA2000,B+0xABA3000,B+0xABA4000]:
        code[page]=code.get(page,b'')
    fixups=[]
    def materialize(vt,slots):
        for off in slots:
            f=im.fixup(vt+off);assert f['auth']==1 and f['key']==0 and f['addrdiv']==1
            put(s,f['field'],sign(f['target'],blend(f['field'],f['diversity']),IA),8);fixups.append(f)
    materialize(SVT,[0xB8,0x108,0x1A8])
    materialize(DVT,[0x20,0x28,0x48,0x50,0x58,0xA8,0xC0,0xD0,0xF0,0x128])
    materialize(B+0x7A90C18,[0x20,0x28,0x38,0x48,0x50,0x58])
    materialize(B+0x7A92AD0,[0x48,0x50,0x58])
    # Bind any concrete tiny symbol retain/release wrappers by their exact function bounds.
    import bisect
    for f in fixups:
        e=f['target']
        if B+0x8580000<=e<B+0x85C0000:
            j=bisect.bisect_right(starts,e)-1
            for row in im.window(starts[j]-B,starts[j+1]-B):code[row['pc']]=bytes.fromhex(row['bytes']);rows.append(row)
    # Software buffer function ABI stops before entering the separately retained native allocator.
    for a in range(B+0x8026C54,B+0x8026C8C,4):code.pop(a,None)
    for a in (B+0x8026000,B+0x802D000,B+0x802E000):code[a]=code.get(a,b'')
    cases=[];services=[]
    def call(name,frame,abi,boundary=RETURN):
        checkpoint=out/(name+'.json')
        if checkpoint.exists():
            cached=json.loads(checkpoint.read_text())
            if cached['incoming_frame']==frame and cached['component_abi']==abi and cached['stop']['kind']!='unicorn_error' and not(cached['stop']['kind']=='unbound_code'and cached['stop']['pc']in code) and all(code.get(t['pc'],b'').hex()==t['bytes']for t in cached['trace']):
                for e in cached['accesses']:
                    if e['op']=='store':put(s,e['address'],e['value'],e['width'])
                cases.append(dict(name=name,retired_instructions=cached['retired_instructions'],stop=cached['stop']));return cached
        s.trace=[];r=raw_target(code,frame,s,boundary=boundary)
        r.update(incoming_frame=frame,component_abi=abi,memory=[dict(address=a,value=v)for a,v in sorted(s.memory.items())])
        checkpoint.write_text(json.dumps(r,indent=2)+'\n');cases.append(dict(name=name,retired_instructions=r['retired_instructions'],stop=r['stop']));return r
    def fresh(pc,regs,sp=0x768E00):
        f=frame_at(base,B+pc,regs,sp=sp);f['x'][30]=RETURN;return f
    def step(r,pc=None,regs=None):
        f=copy.deepcopy(r['frame']);f['pc']=pc if pc is not None else f['x'][30]
        for k,v in(regs or{}).items():f['x'][k]=v
        return f
    def resume_services(name,frame,abi,boundary=RETURN):
        for i in range(30):
            r=call(name+'-'+str(i),frame,abi,boundary)
            stop=r['stop'];pc=stop['pc']
            if stop['kind']=='system_register'and'tpidr_el1'in stop['operand']:
                reg=int(stop['operand'].split(',')[0][1:]);frame=step(r,pc+4,{reg:THREAD})
                services.append(dict(path=name,kind='software_thread_pointer',pc=pc,value=THREAD));continue
            if stop['kind']=='unbound_code'and pc in (B+0x802DCBC,B+0x802E72C):
                services.append(dict(path=name,kind='finite_detached_registry_rwlock',entry=pc))
                frame=step(r,regs={0:0});continue
            if stop['kind']=='memory'and pc==B+0x85F8B40:
                services.append(dict(path=name,kind='finite_iterator_allocation_failure',site=pc,return_pc=B+0x85F8B64,value=0))
                frame=step(r,B+0x85F8B64,{0:0});continue
            if stop['kind']=='unbound_code'and pc==B+0x8026C54:
                f=r['frame'];assert f['x'][0]==B+0x7AEF4B1 and f['x'][1]==64
                dest=DATA if f['x'][19]==DICT else REGDATA
                assert f['x'][19]in(DICT,REGDICT)
                if dest not in s.memory:zero(s,dest,64)
                services.append(dict(path=name,kind='software_zero_dict_buffer',address=dest,size=64))
                frame=step(r,regs={0:dest,1:64});continue
            return r
        raise RuntimeError('unexpected service loop')
    # New software thread record, not a native kernel thread.
    put(s,THREAD+0x4A0,11,4)
    assert im.read(B+0x709CCB3,8)==b'OSArray\0'
    # Real upstream OSMetaClass argument ABI from OSArray/OSCollection class macros.
    meta=call('actual-array-metaclass-parent-producer',fresh(0x857D86C,{0:B+0xABA1680,1:B+0x709CCB3,2:B+0xABA1940,3:0x28}),
        dict(provenance='UPSTREAM_OSARRAY_META_CTOR_ARGUMENT_ABI',source='OSDefineMetaClassAndStructorsWithZone(OSArray,OSCollection)',parent=B+0xABA1940))
    assert meta['stop']['pc']==B+0x857D8BC and number_at(s,B+0xABA1690,8)==B+0xABA1940
    # Actual new dictionary and concrete receiver constructor tails.
    for name,address,entry,post,counter,size in [('property-dict',DICT,0x8589D3C,0x8589D94,B+0xABA1744,0x28),
            ('registry-dict',REGDICT,0x8589D3C,0x8589D94,B+0xABA1744,0x28),
            ('receiver',RECEIVER,0x8616A68,0x8616AC8,B+0xABA2304,0x88)]:
        native=call(name+'-native-alloc',fresh(entry,{}),dict(provenance='ACTUAL_CONCRETE_ALLOC_ENTRY'))
        zero(s,address,size);put(s,counter,1,4)
        ctor=resume_services(name+'-ctor',step(native,B+post,{0:address}),dict(provenance='FRESH_ZERO_POSTALLOCATION_ABI',address=address,size=size,component_counter=counter,initial_counter=1))
        assert ctor['stop']==dict(kind='returned',pc=RETURN)
    initialized=resume_services('property-dict-init',fresh(0x8588EEC,{0:DICT,1:4}),dict(provenance='ACTUAL_OSDICTIONARY_INIT',capacity=4))
    assert initialized['stop']==dict(kind='returned',pc=RETURN)and initialized['frame']['x'][0]==1
    # Build a real recursive-lock object using actual initialization stores.
    lock_native=call('native-recursive-lock-group-stop',fresh(0x85EDF24,{}),dict(provenance='ACTUAL_IORECURSIVELOCKALLOC_ENTRY'))
    zero(s,LOCK,0x28);zero(s,GROUP,0x18)
    lock=resume_services('actual-fresh-lock-init',step(lock_native,B+0x85EDF60,{0:LOCK,19:GROUP}),dict(
        provenance='POSTALLOCATION_SOFTWARE_LOCK_GROUP_ABI',address=LOCK,group=GROUP,group_flags=0,group_count=0))
    assert lock['stop']==dict(kind='returned',pc=RETURN)
    # Full base init selected provided-dictionary path; actual store/retain.
    init=call('native-registry-init-expansion-stop',fresh(0x85FB490,{0:RECEIVER,1:DICT}),dict(provenance='ACTUAL_BASE_INIT_WITH_CONSTRUCTED_DICT'))
    assert init['stop']['pc']==B+0x85FB4B8
    zero(s,EXP,0x20)
    with_exp=call('actual-expansion-publication',step(init,B+0x85FB4D0,{0:EXP}),dict(
        provenance='FRESH_ZERO_EXPANSION_ALLOCATION_ABI',address=EXP,size=0x20),boundary=B+0x85EDF24)
    with_lock=resume_services('actual-lock-and-property-dict-publication',step(with_exp,regs={0:LOCK}),dict(
        provenance='RETURN_TARGET_CONSTRUCTED_LOCK_TO_ACTUAL_BASE_INIT',lock=LOCK))
    assert with_lock['stop']['pc']==B+0x85FB65C
    # The registry dictionary was genuinely constructed above; actual caller
    # performs its initWithCapacity(4), stores and sets its increment.
    put(s,B+0xABA4298,0,8) # explicit optional-name bootstrap ABI, not native key result
    ready=resume_services('actual-registry-dictionary-and-init-return',step(with_lock,B+0x85FB680,{0:REGDICT}),dict(
        provenance='POSTALLOCATION_REGISTRY_DICT_FACTORY_ABI',constructed_dictionary=REGDICT,
        optional_name_key_bootstrap=0,optional_name_key_native='absent'))
    assert ready['stop']==dict(kind='returned',pc=RETURN)and ready['frame']['x'][0]==1
    assert number_at(s,RECEIVER+0x10,8)==EXP and number_at(s,RECEIVER+0x20,8)==DICT
    assert number_at(s,RECEIVER+0x18,8)==REGDICT and number_at(s,EXP,8)==LOCK
    tail=copy.deepcopy(base);tail['x'][20]=RECEIVER
    written=resume_services('actual-dt-property-write-and-release',tail,dict(
        provenance='NEW_CONSTRUCTED_REGISTRY_COMPONENT_ON_SAVED_DT_TAIL',receiver=RECEIVER,
        native_receiver_frame='preserved-original-registry-stop.json'),boundary=B+0x85F4470)
    assert written['stop']==dict(kind='returned',pc=B+0x85F4470)
    read=resume_services('actual-property-read',fresh(0x85FA8AC,{0:RECEIVER,1:SYMBOL}),dict(provenance='ACTUAL_GETPROPERTY_OSSYMBOL',receiver=RECEIVER,key=SYMBOL))
    assert read['stop']==dict(kind='returned',pc=RETURN)and read['frame']['x'][0]==ARRAY
    replaced=resume_services('actual-same-value-replacement',fresh(0x85FB120,{0:RECEIVER,1:SYMBOL,2:ARRAY}),dict(
        provenance='ACTUAL_SETPROPERTY_SAME_VALUE_REPLACEMENT',receiver=RECEIVER,key=SYMBOL,value=ARRAY))
    assert replaced['stop']==dict(kind='returned',pc=RETURN)and replaced['frame']['x'][0]==1
    reread=resume_services('actual-property-read-after-replacement',fresh(0x85FA8AC,{0:RECEIVER,1:SYMBOL}),dict(provenance='ACTUAL_GETPROPERTY_AFTER_REPLACEMENT'))
    assert reread['stop']==dict(kind='returned',pc=RETURN)and reread['frame']['x'][0]==ARRAY
    assert number_at(s,DICT+0x14,4)==1 and number_at(s,DICT+0xC,4)==2
    assert(number_at(s,DATA,8),number_at(s,DATA+8,8))==(SYMBOL,ARRAY)
    assert number_at(s,ARRAY+8,4)==0x10001 and number_at(s,SYMBOL+8,4)==0x10002
    assert number_at(s,LOCK+0x18,8)==0 and number_at(s,LOCK+0x20,4)==0 and number_at(s,LOCK+8,8)==0
    so=out/'registry_object.so';subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(so),str(Path(__file__).with_suffix('.c'))],check=True)
    lib=C.CDLL(str(so.resolve()));lib.registry_model.restype=C.c_int
    lib.registry_model.argtypes=[C.c_uint64,C.c_uint64,C.c_uint32,C.c_uint32,C.c_uint32,C.c_uint32]
    assert lib.registry_model(number_at(s,DATA,8),number_at(s,DATA+8,8),number_at(s,DICT+20,4),number_at(s,DICT+12,4),number_at(s,ARRAY+8,4),number_at(s,SYMBOL+8,4))==1
    (out/'services.json').write_text(json.dumps(services,indent=2)+'\n')
    (out/'target-bindings.json').write_text(json.dumps(dict(new_words=rows,fixups=fixups),indent=2)+'\n')
    final=dict(frame=written['frame'],memory=[dict(address=a,value=v)for a,v in sorted(s.memory.items())],provenance='FRESH_CONSTRUCTED_REGISTRY_WITH_ACTUAL_PROPERTY_WRITE_READ_REPLACEMENT',native_receiver='absent',source_checkpoint=str(args.previous))
    (out/'completed-registry-component.json').write_text(json.dumps(final,indent=2)+'\n')
    result=dict(status='PASS_ACTUAL_REGISTRY_WRITE_READ_REPLACE',new_retired_instructions=sum(x['retired_instructions']for x in cases),
        receiver=RECEIVER,property_dictionary=DICT,registry_dictionary=REGDICT,storage=DATA,key=SYMBOL,value=ARRAY,
        count=1,capacity=4,update_stamp=2,array_packed_refcount=number_at(s,ARRAY+8,4),symbol_packed_refcount=number_at(s,SYMBOL+8,4),
        lock_released=True,actual_getproperty_return=ARRAY,C_source_model_pass=True,native_receiver='absent',old_cases_reexecuted=0,components=cases)
    (out/'results.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result,indent=2))

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
    p.add_argument('--previous',type=Path,default=Path('../../avd-resource-registry/publication-continuation.json'))
    p.add_argument('--bindings',type=Path,default=Path('../../avd-device-memory-segments/target-bindings.json'))
    p.add_argument('--extra-bindings',type=Path,nargs='+',default=[Path('../../'+x+'/target-bindings.json')for x in ['avd-subrange-memory','avd-device-memory-publish','avd-resource-registry']])
    p.add_argument('--output',type=Path,default=Path('../../avd-registry-object'));run(p.parse_args())
