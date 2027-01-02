"""Target nameMatching factory and consumers, on entirely new component RAM."""
from __future__ import annotations
import argparse, copy, ctypes as C, json, subprocess, sys
from bisect import bisect_right
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'avd'))
from accessor import NeedInput, blend
from community_provider import Image,B
from community_packet import IA,authenticate48
from community_irq_copy import sign
from registry_object import raw_target
from device_memory_segments import SegmentState
from community_provider_mapping import function_starts

DICT=0xA00000;KEYSYM=0xA10000;VALUE=0xA20000;DATA=0xA30000;CHARS=0xA40000
KEY=B+0xABA2C60;KEYLIT=B+0x70A9679;NAMELIT=B+0x731D491
RETURN=0x7FFF9D00;GUARD=B+0xAB4D000


def write(path,obj):path.write_text(json.dumps(obj,indent=2)+'\n')
def put(s,a,v,n):s.memory.update({a+j:b for j,b in enumerate((v&((1<<(8*n))-1)).to_bytes(n,'little'))})
def number(s,a,n):return int.from_bytes(bytes(s.memory[a+j]for j in range(n)),'little')
def zero(s,a,n):
    assert all(a+j not in s.memory for j in range(n)),hex(a)
    s.memory.update({a+j:0 for j in range(n)})
def cstring(s,a):
    result=bytearray()
    while s.memory[a]:result.append(s.memory[a]);a+=1
    return bytes(result)


class State(SegmentState):
    def __init__(self,memory,literal,*,pac_profile=None,alias_memory=False,extra_write_ranges=(),memory_snapshot=None):
        super().__init__({} if alias_memory else memory,literal)
        if alias_memory:self.memory=memory
        self.provenance='fresh nameMatching component; reused executor/method code only'
        self.pac_profile=copy.deepcopy(pac_profile)
        self.extra_write_ranges=tuple(extra_write_ranges)
        self.memory_snapshot=memory_snapshot
        if pac_profile is not None:
            assert (pac_profile['algorithm'],pac_profile['version'],pac_profile['va_bits'])==('qarma5','base',48)
            self.pac_keys={short:(pac_profile['keys'][name]['lo'],pac_profile['keys'][name]['hi'])
                for short,name in [('IA','APIA'),('IB','APIB'),('DA','APDA')]}

    def snapshot_memory(self):
        """Serialize caller-owned RAM without changing its identity or bytes."""
        if self.memory_snapshot is not None:return self.memory_snapshot(self.memory)
        return [dict(address=a,value=v)for a,v in sorted(self.memory.items())]

    def authenticate(self,key,raw,modifier,pc):
        if self.pac_profile is None:return super().authenticate(key,raw,modifier,pc)
        p=self.pac_profile
        value,ok=authenticate48(raw,modifier,*self.pac_keys[key],algorithm=p['algorithm'],version=p['version'])
        if not ok:raise NeedInput('authentication',pc=pc,key=key,raw=raw,modifier=modifier,profile=p['label'])
        self.trace.append(dict(op='authentication_input',pc=pc,key=key,raw=raw,modifier=modifier,
            result=value,profile=p['label']))
        return value

    def store(self,a,n,v,pc):
        if not(0xA00000<=a and a+n<=0xA50000 or 0xB00000<=a and a+n<=0xB10000 or
            any(lo<=a and a+n<=hi for lo,hi in self.extra_write_ranges) or
            a in (KEY,B+0xABA198C,B+0xABA19B4,B+0xABA1744,B+0xABA38C0,B+0xABA38B8) and n in (4,8)):
            raise NeedInput('write_backing',pc=pc,address=a,width=n)
        put(self,a,v,n)
        self.trace.append(dict(op='store',pc=pc,address=a,width=n,value=v&((1<<(8*n))-1)))


def create_factory_component(args,*,memory=None,caller_frame=None,pac_profile=None,caller_stack_ranges=(),memory_snapshot=None):
    """Construct on the supplied memory dict itself, preserving the caller Frame.

    Requires absent fresh-object ranges and an unpublished IONameMatch global.
    Caller stack writes outside the private component stack require an explicit
    caller_stack_ranges ABI. No prior object or checkpoint is imported.
    memory_snapshot(memory) optionally selects the serialized checkpoint shape.
    """
    out=args.output;out.mkdir(parents=True,exist_ok=True)
    assert (out/'experiment.json').exists()
    im=Image(args.kernel);starts=function_starts(im);rows={};code={}
    def bind_function(entry):
        i=bisect_right(starts,B+entry)-1
        for r in im.window(starts[i]-B,starts[i+1]-B):
            code[r['pc']]=bytes.fromhex(r['bytes']);rows[r['pc']]=r
    # Reuse method word maps only. No old checkpoint/RAM/result is loaded.
    for d in ['avd-device-memory-publish','avd-resource-registry','avd-registry-object']:
        binding=json.loads((args.results_root/d/'target-bindings.json').read_text())
        for r in binding['new_words']:
            code[r['pc']]=bytes.fromhex(r['bytes']);rows[r['pc']]=r
    for entry in [0x861F9F4,0x85C17B0,0x85C191C,0x85BFE90,0x8589D3C,
        0x8588EEC,0x8587DCC,0x8588590,0x7FC0A50]:bind_function(entry)
    for lo,hi in [(0x861A2F8,0x861A30C),(0x85C0BAC,0x85C0C1C)]:
        for r in im.window(lo,hi):code[r['pc']]=bytes.fromhex(r['bytes']);rows[r['pc']]=r
    # These explicit function services preserve their native entry Frames.
    for a in list(code):
        if B+0x85C0828<=a<B+0x85C0BAC or B+0x85C0BAC<=a<B+0x85C0D00 or B+0x8026C54<=a<B+0x8026C8C:
            code.pop(a)
    s=State({} if memory is None else memory,b'',pac_profile=pac_profile,
        alias_memory=memory is not None,extra_write_ranges=caller_stack_ranges,
        memory_snapshot=memory_snapshot)
    assert all(KEY+j not in s.memory for j in range(8)), 'IONameMatch global already supplied; fresh-key component required'
    literals={}
    for address,expected in [(KEYLIT,b'IONameMatch'),(NAMELIT,b'AppleT8132ANEHAL')]:
        raw=im.read(address,80).split(b'\0',1)[0]+b'\0';assert raw[:-1]==expected
        for j,v in enumerate(raw):
            if memory is not None and address+j in s.memory:assert s.memory[address+j]==v,'target literal conflict'
            s.memory[address+j]=v
        literals[hex(address)]=raw.hex()
    write(out/'api-evidence.json',dict(api='IOService::nameMatching(const char*, OSDictionary*)',
        factory_entry=B+0x861F9F4,factory_full_bounds=[B+0x861F9F4,B+0x861FB20],
        factory_key_read=B+0x861FA1C,key_global=KEY,key_literal=KEYLIT,key_text='IONameMatch',
        key_writer=B+0x861A308,provider_class_other_global=B+0xABA2758,
        provider_class_other_writer=B+0x861A2F4,
        provider_class_other_text=im.read(B+0x70A965D,16).split(b'\0')[0].decode(),
        key_initializer_words=im.window(0x861A2E4,0x861A30C),
        source='xnu-10063.141.1 IOService.cpp initialize/serviceMatching/nameMatching; IOKitKeys.h:89..90'))
    # Exact fresh methods, constructors write each object's own vptr.
    fixups=[]
    for vt,slots in [(B+0x7A912D0,[0x20,0x28,0x48,0x50,0x58,0xA8,0xC0,0xD0,0xF0,0x128]),
                     (B+0x7A92AD0,[0x20,0x28,0x48,0x50,0x58,0xA8]),
                     (B+0x7A92BB8,[0x68])]:
        for off in slots:
            f=im.fixup(vt+off);assert (f['auth'],f['key'],f['addrdiv'])==(1,0,1)
            value=sign(f['target'],blend(f['field'],f['diversity']),s.pac_keys['IA'] if pac_profile is not None else IA)
            if memory is not None and any(f['field']+j in s.memory for j in range(8)):
                assert all(f['field']+j in s.memory for j in range(8)) and number(s,f['field'],8)==value,'method fixup/profile conflict'
            put(s,f['field'],value,8)
            fixups.append(f);bind_function(f['target']-B)
    for page in [0xA00000,0xA10000,0xA20000,0xA30000,0xA40000,
                 *range(0xB00000,0xB10000,0x1000),B+0xABA1000,B+0xABA2000,B+0xABA3000,
                 B+0x7FC6000,B+0x85C0000,B+0x8026000]:
        code[page]=code.get(page,b'')
    for lo,hi in caller_stack_ranges:
        for page in range(lo&~0xFFF,(hi+0xFFF)&~0xFFF,0x1000):
            code[page]=code.get(page,b'') # admit writes; strict loads stay absent
    abi=dict(provenance='NEW_EMPTY_RAM_NAMEMATCHING_COMPONENT',
        copied_old_ram=False,software_pac='existing LAB QARMA keys, same executor code',
        factory_entry=B+0x861F9F4,factory_args=[NAMELIT,0],
        fresh_objects=dict(dictionary=DICT,key_symbol=KEYSYM,value_symbol=VALUE),
        software_guard=dict(address=GUARD,value=0xC0DEC0DEC0DEC0DE),
        native_allocator_intern_and_metaclass_dispatch='absent; strict Frames saved',
        counters='detached fresh component accounting seeded1 only after strict ctor read',
        policy='explicit nonpermanent after actual native RORGN-policy read stop',
        services='bounded strnlen; empty finite find; local finite insert; exact-sized zero kalloc; actual constructor returns')
    if pac_profile is not None:
        abi.update(provenance='FRESH_NAMEMATCHING_UNIFIED_AP_PAC',software_pac=copy.deepcopy(pac_profile),
            memory_mode='same supplied memory dictionary; no copy' if memory is not None else 'new empty component memory',
            caller_frame=copy.deepcopy(caller_frame),caller_stack_ranges=list(caller_stack_ranges))
    write(out/'abi.json',abi);cases=[];services=[];pool={}
    def fresh(pc,regs=None,sp=0xB0E000):
        f=dict(pc=B+pc,sp=sp,x=[0]*31,q=[0]*32,nzcv=0,fpcr=0,fpsr=0)
        f['x'][30]=RETURN
        for k,v in (regs or {}).items():f['x'][k]=v
        return f
    def call(name,frame,boundary=RETURN,override=None):
        selected=code if override is None else override;p=out/(name+'.json')
        def same_read_inputs(cached):
            written=set()
            for e in cached['accesses']:
                if e['op']=='store':written.update(range(e['address'],e['address']+e['width']))
                elif e['op']=='load':
                    raw=e['value'].to_bytes(e['width'],'little')
                    if any(a not in written and s.memory.get(a)!=v for a,v in zip(range(e['address'],e['address']+e['width']),raw)):
                        return False
            stop=cached['stop']
            return stop['kind']!='memory' or stop['first_missing'] not in s.memory
        if p.exists():
            r=json.loads(p.read_text())
            if (r['incoming_frame']==frame and r['component_abi']==abi and
                r['stop']['kind']!='unicorn_error' and
                same_read_inputs(r) and
                not(r['stop']['kind']=='unbound_code' and r['stop']['pc'] in selected) and
                all(selected.get(t['pc'],b'').hex()==t['bytes']for t in r['trace'])):
                for e in r['accesses']:
                    if e['op']=='store':put(s,e['address'],e['value'],e['width'])
                r['memory']=s.snapshot_memory()
                cases.append(dict(name=name,retired_instructions=r['retired_instructions'],stop=r['stop']));return r
        s.trace=[];r=raw_target(selected,frame,s,boundary=boundary)
        r.update(incoming_frame=frame,component_abi=abi)
        if 'memory'not in r:r['memory']=s.snapshot_memory()
        write(p,r);cases.append(dict(name=name,retired_instructions=r['retired_instructions'],stop=r['stop']));return r
    def step(r,pc=None,regs=None):
        f=copy.deepcopy(r['frame']);f['pc']=pc if pc is not None else f['x'][30]
        for k,v in (regs or {}).items():f['x'][k]=v
        return f
    def returned(r,value,service):
        services.append(dict(service=service,entry=r['frame']['pc'],return_pc=r['frame']['x'][30],value=value))
        return step(r,regs={0:value})
    def native_code(lo,hi):
        result=code.copy()
        for r in im.window(lo,hi):result[r['pc']]=bytes.fromhex(r['bytes']);rows[r['pc']]=r
        return result
    def construct(kind):
        address=DICT if kind=='dictionary'else KEYSYM if kind=='key'else VALUE
        entry,post,counter,size=(0x8589D3C,0x8589D94,B+0xABA1744,40)if kind=='dictionary'else(0x85BFE90,0x85BFEB0,B+0xABA198C,32)
        native=call(kind+'-native-allocation',fresh(entry,sp=0xB08000))
        assert native['stop']['kind']=='memory',native['stop']
        zero(s,address,size)
        services.append(dict(service='fresh_zero_postallocation_object',address=address,size=size,
            native_stop=native['stop'],constructor_pc=B+post,object_PAC_written_by='actual constructor only'))
        ctor=call(kind+'-actual-constructor-prefix',step(native,B+post,{0:address}))
        if ctor['stop']['kind']=='memory'and ctor['stop'].get('address')==counter:
            put(s,counter,1,4)
            services.append(dict(service='fresh_detached_class_accounting',counter=counter,initial=1))
            ctor=call(kind+'-actual-constructor-return',ctor['frame'])
        assert ctor['stop']==dict(kind='returned',pc=RETURN),ctor['stop']
        return address
    def drive(name,frame,boundary=RETURN):
        for i in range(40):
            r=call(name+'-'+str(i),frame,boundary);stop=r['stop'];pc=stop['pc']
            if stop['kind']=='unbound_code'and pc==B+0x7FC6820:
                text=cstring(s,r['frame']['x'][0]);assert len(text)<r['frame']['x'][1]
                frame=returned(r,len(text),'finite_bounded_strnlen');continue
            if stop['kind']=='unbound_code'and pc==B+0x85C0828:
                # Preserve actual native find entry then execute to its real
                # software-guard/thread/SMR dependency, without native pool RAM.
                probe=call(name+'-native-find-'+str(i),r['frame'],override=native_code(0x85C0828,0x85C08F0))
                if probe['stop']['kind']=='memory'and probe['stop'].get('address')==GUARD:
                    put(s,GUARD,abi['software_guard']['value'],8)
                    services.append(dict(service='new_software_stack_guard',address=GUARD,value=abi['software_guard']['value']))
                    probe=call(name+'-find-software-guard-'+str(i),probe['frame'],override=native_code(0x85C0828,0x85C08F0))
                assert probe['stop']['kind']=='system_register',probe['stop']
                assert cstring(s,r['frame']['x'][1]).decode()not in pool
                frame=returned(r,0,'finite_empty_local_intern_lookup');continue
            if stop['kind']=='memory'and pc in (B+0x85C1824,B+0x85C1998):
                frame=step(r,B+(0x85C1830 if pc==B+0x85C1824 else 0x85C19EC),{23:0})
                services.append(dict(service='explicit_nonpermanent_component_policy',native_stop=pc,resume_pc=frame['pc']));continue
            if stop['kind']=='memory'and pc in (B+0x85C1880,B+0x85C19F4):
                address=construct('key'if r['frame']['x'][19]==KEYLIT else'value')
                frame=step(r,B+(0x85C18A4 if pc==B+0x85C1880 else 0x85C1A18),{0:address})
                services.append(dict(service='actual_constructed_symbol_at_meta_allocation_return',native_stop=pc,value=address));continue
            if stop['kind']=='memory'and pc==B+0x85BFEA0 and stop.get('address')==B+0x7A92A78:
                # A completed derived-vptr writer allows the real virtual call
                # to enter OSSymbol::MetaClass::alloc. Preserve its native zone
                # stop and continue its own allocator-return Frame/stack.
                text=r['frame']['x'][19]
                assert text in (KEYLIT,NAMELIT),hex(text)
                address=KEYSYM if text==KEYLIT else VALUE
                zero(s,address,32)
                services.append(dict(service='fresh_zero_symbol_at_actual_native_zone_allocation_return',
                    address=address,size=32,native_stop=stop,native_frame=r['frame'],
                    constructor_pc=B+0x85BFEB0,original_virtual_caller_preserved=True))
                frame=step(r,B+0x85BFEB0,{0:address});continue
            if stop['kind']=='memory'and pc==B+0x85BFEE0 and stop.get('address')==B+0xABA19B4:
                # The real cold OSSymbol counter was produced as zero by its
                # pending meta constructor. Preserve that value and let the
                # first actual allocation propagate to its OSString parent.
                counter=B+0xABA19B4
                assert all(counter+j not in s.memory for j in range(4))
                put(s,counter,1,4)
                services.append(dict(service='detached_existing_parent_class_accounting',
                    counter=counter,initial=1,parent='OSString',native_stop=stop,
                    child_counter='retained target-produced value; never overwritten'))
                frame=r['frame'];continue
            if stop['kind']=='unbound_code'and pc==B+0x8026C54:
                native=call(name+'-native-buffer-'+str(i),r['frame'],override=native_code(0x8026C54,0x8026C8C))
                assert native['stop']['kind']=='memory',native['stop']
                size=r['frame']['x'][1];address=CHARS if r['frame']['x'][0]==B+0x7AD5E60 else DATA
                assert (address,size)in [(CHARS,17),(DATA,32)],(hex(address),size)
                zero(s,address,size)
                frame=returned(r,address,'fresh_zero_buffer_at_real_kalloc_entry')
                frame['x'][1]=size;services[-1].update(address=address,size=size);continue
            if stop['kind']=='unbound_code'and pc==B+0x85C0BAC:
                native=call(name+'-native-insert-'+str(i),r['frame'],override=native_code(0x85C0BAC,0x85C0C1C))
                assert native['stop']['kind']=='memory'and native['stop']['pc']==B+0x85C0BE4,native['stop']
                tagged=call(name+'-actual-hashed-flag-'+str(i),step(native,B+0x85C0BF0),override=native_code(0x85C0BAC,0x85C0C1C))
                assert tagged['stop']['kind']=='system_register',tagged['stop']
                text=cstring(s,r['frame']['x'][2]).decode();symbol=number(s,r['frame']['x'][1],8)
                pool[text]=symbol;frame=returned(r,0,'finite_local_symbol_insert')
                services[-1].update(text=text,symbol=symbol,native_pool='absent');continue
            if stop['kind']=='memory'and pc==B+0x861FA94:
                address=construct('dictionary');frame=step(r,B+0x861FAB8,{0:address})
                services.append(dict(service='actual_constructed_dict_at_meta_alloc_return',value=address,native_meta='uninitialized/absent'));continue
            if stop['kind']=='memory'and pc==B+0x8588F6C and stop.get('address')==B+0xABA38B8:
                put(s,B+0xABA38B8,0,8);frame=r['frame']
                services.append(dict(service='fresh_component_container_accounting',address=B+0xABA38B8,initial=0,
                    source='OSDictionary::initWithCapacity OSCONTAINER_ACCUMSIZE'))
                continue
            return r
        raise RuntimeError('unexpected service loop')
    # Full original factory reaches the real, still absent key global after
    # producing a copied symbol and constructing/initializing its dictionary.
    incoming=fresh(0x861F9F4,{0:NAMELIT,1:0}) if caller_frame is None else copy.deepcopy(caller_frame)
    assert incoming['pc']==B+0x861F9F4 and incoming['x'][:2]==[NAMELIT,0]
    caller_return=incoming['x'][30]
    pending=drive('factory-to-missing-key',incoming,boundary=caller_return)
    assert pending['stop']==dict(kind='memory',pc=B+0x861FA1C,address=KEY,width=8,first_missing=KEY),pending['stop']
    write(out/'native-global-key-publication-stop.json',pending)
    # Execute actual initialize's key call + store in this same new component.
    key=drive('actual-key-producer',fresh(0x861A2F8,sp=0xB0A000),boundary=B+0x861A30C)
    assert key['stop']==dict(kind='returned',pc=B+0x861A30C)and number(s,KEY,8)==KEYSYM,key['stop']
    factory=drive('complete-original-factory',pending['frame'],boundary=caller_return)
    assert factory['stop']==dict(kind='returned',pc=caller_return)and factory['frame']['x'][0]==DICT,factory['stop']
    return dict(state=s,drive=drive,fresh=fresh,call=call,construct=construct,code=code,rows=rows,
        fixups=fixups,literals=literals,abi=abi,cases=cases,services=services,pool=pool,
        factory=factory,incoming_frame=incoming,output=out)


def validate_component(component,*,memory_snapshot=None):
    """New target read/replacement calls plus the independent source C model."""
    s=component['state'];drive=component['drive'];fresh=component['fresh'];out=component['output']
    if memory_snapshot is not None:s.memory_snapshot=memory_snapshot
    factory=component['factory'];abi=component['abi'];pool=component['pool'];cases=component['cases']
    services=component['services'];fixups=component['fixups'];literals=component['literals'];rows=component['rows']
    lookup=drive('actual-dictionary-read',fresh(0x8587DCC,{0:DICT,1:KEYSYM}))
    assert lookup['stop']==dict(kind='returned',pc=RETURN)and lookup['frame']['x'][0]==VALUE,lookup['stop']
    string=drive('actual-virtual-value-string',fresh(0x867B1AC,{1:VALUE}),boundary=B+0x867B1D4)
    assert string['stop']==dict(kind='returned',pc=B+0x867B1D4)and string['frame']['x'][0]==CHARS,string['stop']
    replacement=drive('actual-same-value-replacement',fresh(0x8588584,{0:DICT,1:KEYSYM,2:VALUE}))
    assert replacement['stop']==dict(kind='returned',pc=RETURN)and replacement['frame']['x'][0]==1,replacement['stop']
    reread=drive('actual-read-after-replacement',fresh(0x8587DCC,{0:DICT,1:KEYSYM}))
    assert reread['stop']==dict(kind='returned',pc=RETURN)and reread['frame']['x'][0]==VALUE,reread['stop']
    assert (number(s,DATA,8),number(s,DATA+8,8))==(KEYSYM,VALUE)
    so=out/'matching_service.so';subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(so),str(Path(__file__).with_suffix('.c'))],check=True)
    lib=C.CDLL(str(so.resolve()));model=lib.matching_service_model;model.restype=C.c_int
    model.argtypes=[C.c_char_p,C.c_char_p]+[C.c_uint32]*9
    args_c=[cstring(s,KEYLIT),cstring(s,CHARS),number(s,DICT+0x14,4),number(s,DICT+0x18,4),
        number(s,DICT+0x1C,4),number(s,DICT+0xC,4),number(s,DICT+8,4),number(s,KEYSYM+8,4),
        number(s,VALUE+8,4),number(s,KEYSYM+12,4),number(s,VALUE+12,4)]
    assert model(*args_c)==1,args_c
    final=dict(frame=factory['frame'],memory=s.snapshot_memory(),
        provenance='FRESH_TARGET_NAMEMATCHING_DICTIONARY',component_abi=abi,
        frame_role='original factory return; RAM includes subsequent dictionary read/replacement consumers',
        matching_dictionary=DICT,key=KEYSYM,value=VALUE,finite_pool=pool,
        native_factory_stops='numbered original target Frames; native runtime remains absent')
    write(out/'completed-matching-dictionary.json',final)
    for name,address,size in [('dictionary',DICT,40),('key-symbol',KEYSYM,32),
        ('value-symbol',VALUE,32),('dictionary-storage',DATA,32),('copied-value-string',CHARS,17)]:
        (out/(name+'.bin')).write_bytes(bytes(s.memory[address+j]for j in range(size)))
    write(out/'services.json',services)
    write(out/'target-bindings.json',dict(api='IOService::nameMatching(const char*, OSDictionary*)',
        function_bounds=[B+0x861F9F4,B+0x861FB20],key_global=KEY,key_literal=KEYLIT,
        actual_key_store=B+0x861A308,literals=literals,fixups=fixups,new_words=list(rows.values())))
    result=dict(status='PASS_FULL_TARGET_NAMEMATCHING_FACTORY_AND_CONSUMERS',api='IOService::nameMatching(const char*, OSDictionary*)',
        new_retired_instructions=sum(c['retired_instructions']for c in cases),old_cases_reexecuted=0,
        dictionary=DICT,count=args_c[2],capacity=args_c[3],increment=args_c[4],stamp=args_c[5],dict_refcount=args_c[6],
        key=dict(text='IONameMatch',symbol=KEYSYM,global_address=KEY,packed_refcount=args_c[7],packed_string=args_c[9]),
        value=dict(text='AppleT8132ANEHAL',symbol=VALUE,string_buffer=CHARS,packed_refcount=args_c[8],packed_string=args_c[10]),
        actual_getObject_return=VALUE,actual_virtual_getCStringNoCopy=CHARS,C_model_pass=True,
        finite_local_pool=pool,native_allocator_intern_and_metaclass_dispatch='strict stops retained',components=cases)
    write(out/'results.json',result);print(json.dumps(result,indent=2))
    return result


def run(args):
    return validate_component(create_factory_component(args))


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
    p.add_argument('--results-root',type=Path,default=Path('../..'));p.add_argument('--output',type=Path,default=Path('../../ane-matching-service'));run(p.parse_args())
