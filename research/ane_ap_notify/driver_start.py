"""Continue the initialized H11 instance into full start with fresh provider."""
import argparse,copy,ctypes as C,gzip,json,subprocess,types
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
import driver_registry as registry

init,ctor,s,B=registry.init,registry.ctor,registry.s,registry.B
LAB='initialized same-Bus H11 full start entry; fresh provider and explicit LAB services'
GUARD=B+0xab4d000
PROVIDER=init.PROVIDER
ARENA=0x510000

# Extend the existing strict executor's architecture hook only. All target
# bytes remain original; the new PACIA sites sign real formatter callbacks.
import registry_object as shared
_source=shared._source.replace("if op=='pacda':", "if op=='pacia':\n            setx(word&31,sign(x(word&31),x(word>>5&31),pac_keys.get('IA',IA)));uc.reg_write(A.UC_ARM64_REG_PC,pc+4)\n            events.append(dict(pc=pc,op=op))\n        elif op=='pacda':")
assert "if op=='pacia':" in _source
_scope=dict(vars(shared));exec(compile(_source,'<driver_start architecture extension>','exec'),_scope)
raw_target=_scope['raw_target']


def save(path,state,frame,**extra):
    with gzip.open(path,'wt') as stream:
        json.dump(dict(LAB=LAB,frame=frame,memory=s.blocks(state.memory),trace=state.trace,
            written_ranges=state.snapshot_written(),keys={k:list(map(hex,v)) for k,v in init.KEYS.items()},
            **extra),stream,separators=(',',':'))


def load(path):
    loader=types.FunctionType(registry.load.__code__,dict(registry.load.__globals__,LAB=LAB))
    return loader(path)


def restore(path):
    """Return this exact Bus/Frame and its original-word code, without replay."""
    saved,state,frame=load(path);q=path.parent.parent
    source=json.loads((path.parent/'source.json').read_text())
    parent=json.loads((q/'ane-driver-registry/source.json').read_text())
    code={row['pc']:bytes.fromhex(row['bytes']) for row in parent['new_words']}
    for fn in source['functions']:
        for row in fn['words']:code[int(row['pc'],16)]=bytes.fromhex(row['bytes'])
    for row in source['new_bindings']:
        if 'pc' in row:code[row['pc']]=bytes.fromhex(row['bytes'])
    for lo,hi in [(0x8026c54,0x8026c8c),(0x7ffd9f0,0x7ffdb00),
                  (0x802dcbc,0x802dd00),(0x802e72c,0x802e790)]:
        for pc in range(B+lo,B+hi,4):code.pop(pc,None)
    for page in (0x8026000,0x7ffd000,0x802d000,0x802e000):code.setdefault(B+page,b'')
    return saved,state,frame,code


def discover(kernel,q,output):
    output.mkdir(parents=True,exist_ok=True)
    kc=ctor.KC(kernel);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    source=json.loads((q/'ane-driver-registry/source.json').read_text())
    code={row['pc']:bytes.fromhex(row['bytes']) for row in source['new_words']}
    functions=[]
    for start in (0x8eb30a4,0x8eb1308,0x8eb1904,0x88b096c,0x88b0980,0x88b08ac,0x85cbe00):
        entry=B+start;_,section=kc.word(entry);fn=kc.function(entry,section['member'])
        if fn is None:
            following=[]
            for pc in range(entry+4,min(entry+0x20000,section['end']),4):
                actual,_=kc.word(pc)
                if actual==bytes.fromhex('7f2303d5'):following.append(pc)
            assert following,hex(entry)
            fn=dict(entry=hex(entry),end=hex(following[0]),source='next target PACIBSP prologue; original entry from vtable/callsite')
        assert int(fn['entry'],16)==entry,(hex(entry),fn)
        end=int(fn['end'],16);words=[]
        for pc in range(entry,end,4):
            actual,sec=kc.word(pc);assert actual is not None
            code[pc]=actual;decoded=next(cs.disasm(actual,pc))
            words.append(dict(pc=hex(pc),bytes=actual.hex(),op=decoded.mnemonic,operands=decoded.op_str))
        functions.append(dict(entry=hex(entry),end=hex(end),boundary_source=fn['source'],words=words))
    (output/'discovery.json').write_text(json.dumps(dict(functions=functions),indent=2)+'\n')
    (output/'target.asm').write_text('\n'.join(row['pc']+' '+row['bytes']+' '+row['op']+' '+row['operands']
        for fn in functions for row in fn['words'])+'\n')
    print(json.dumps([dict(entry=fn['entry'],end=fn['end'],words=len(fn['words'])) for fn in functions],indent=2))
    return kc,code,functions


class Session(registry.Session):
    def __init__(self,state,base,code,output,parent):
        super().__init__(state,base,code,output)
        self.parent=parent;self.calls=[]
    def call(self,label,frame,boundary=ctor.RETURN):
        path=self.output/('phase-%03d.json.gz'%self.index);self.index+=1
        cached=None
        for a,value in self.readonly.items():
            if a in self.state.memory:assert self.state.memory[a]==value
            else:self.state.memory[a]=value
        if path.exists():
            old,restored,_=load(path)
            stop=old['result']['stop']
            if (old['label']==label and old['incoming_frame']==frame and
                stop['kind']!='unicorn_error' and not(stop['kind']=='unbound_code' and stop['pc'] in self.code) and
                not(stop['kind']=='memory' and stop['first_missing'] in self.readonly) and
                all(self.code.get(row['pc'],b'').hex()==row['bytes'] for row in old['result']['trace'])):
                shadow={};same=True
                for row in old['trace']:
                    if row['op'] not in ('load','store'):continue
                    a,n,value=row['address'],row['width'],row['value']
                    data=value.to_bytes(n,'little')
                    if row['op']=='store':shadow.update((a+j,b) for j,b in enumerate(data))
                    elif any(shadow.get(a+j,self.state.memory.get(a+j))!=b for j,b in enumerate(data)):
                        same=False;break
                if same:cached=old
        if cached:
            old=cached;r=old['result'];self.state.trace=[]
            # Reuse this component's previously executed target effects only
            # after checking every input read in access order. Keep the caller
            # RAM dictionary and unrelated pending stacks, rather than swapping
            # in a cached full memory image from a previous local attempt.
            for row in old['trace']:
                if row['op']=='store':self.state.store(row['address'],row['width'],row['value'],row['pc'])
            self.state.trace=copy.deepcopy(old['trace'])
            save(path,self.state,r['frame'],label=label,incoming_frame=frame,result=r,
                parent=self.parent,services=self.services,continuation_cache='all ordered input reads and original code equal')
        else:
            self.state.trace=[];r=raw_target(self.code,frame,self.state,boundary=boundary)
            save(path,self.state,r['frame'],label=label,incoming_frame=frame,
                result={k:v for k,v in r.items() if k!='memory'},parent=self.parent,services=self.services)
        for a,value in self.readonly.items():
            if a in self.state.memory:assert self.state.memory[a]==value
            else:self.state.memory[a]=value
        self.rows.append(dict(label=label,checkpoint=path.name,instructions=r['retired_instructions'],stop=r['stop']))
        self.calls.extend(dict(pc=row['pc'],bytes=row['bytes']) for row in r['trace'])
        print(label+': '+str(r['stop']),flush=True)
        return r


def provider_init(session):
    # Reuse exactly the original registry/IOService init service mechanism,
    # rebased fresh outputs, while retaining the previously constructed driver.
    addresses=dict(REGEXP=ARENA,LOCK=ARENA+0x1000,PROPERTY=ARENA+0x2000,
        REGISTRY=ARENA+0x3000,PROPDATA=ARENA+0x4000,REGDATA=ARENA+0x5000,SERVICEEXP=ARENA+0x6000)
    session.drive=types.MethodType(types.FunctionType(registry.Session.drive.__code__,
        dict(registry.Session.drive.__globals__,**addresses)),session)
    frame=registry.fresh(session.base,B+0x8613000,{0:PROVIDER,1:0},sp=0x755e00)
    r=session.drive('provider actual IOService init',frame)
    assert r['stop']==dict(kind='returned',pc=ctor.RETURN) and r['frame']['x'][0]==1,r['stop']
    for offset,key in [(0x10,'REGEXP'),(0x18,'REGISTRY'),(0x20,'PROPERTY'),(0x28,'SERVICEEXP')]:
        assert registry.number(session.state,PROVIDER+offset)==addresses[key]
    return r,addresses


def run(kernel,artifacts,q,output):
    assert (output/'experiment.json').exists()
    kc,code,functions=discover(kernel,q,output)
    _,parsed,image,fixups=registry.image_binding(kernel)
    bindings=[]
    def bind(lo,hi):
        for pc in range(B+lo,B+hi,4):
            word,sec=kc.word(pc);assert word is not None
            code[pc]=word
            bindings.append(dict(pc=pc,bytes=word.hex(),member=sec['member']))
    # Existing original formatter and guard producer: no old RAM or outcomes.
    for lo,hi in [(0x814fe28,0x814fe38),(0x8497994,0x8497a28),
                  (0x8036178,0x8036f18)]:bind(lo,hi)
    allocator=kc.function(B+0x8581240,'com.apple.kernel')
    assert allocator and int(allocator['entry'],16)==B+0x8581240
    bind(0x8581240,int(allocator['end'],16)-B)
    for lo,hi in [(0x8026c54,0x8026c8c),(0x7ffd9f0,0x7ffdb00),
                  (0x802dcbc,0x802dd00),(0x802e72c,0x802e790)]:
        for pc in range(B+lo,B+hi,4):code.pop(pc,None)
    for page in (0x8026000,0x7ffd000,0x802d000,0x802e000):code.setdefault(B+page,b'')
    parent_path=q/'ane-driver-registry/completed-init.json.gz'
    parent,state,base=registry.load(parent_path)
    parent_link=dict(checkpoint=str(parent_path),returned_frame=base,driver=hex(ctor.OBJECT),
        transition='returned init -> fresh provider ctor/init -> complete H11 start entry')
    session=Session(state,base,code,output,parent_link)
    # Fresh child stacks reuse only the registry component's scratch stack;
    # the H11 init return Frame and its own caller stack remain untouched.
    vptr=registry.number(state,ctor.OBJECT)
    for address in [B+0x7b3ed90+off for off in (0xa8,0x108,0x1a8)]+[B+0x7c26e48,B+0x7c26e58]:
        f=fixups[address];value=f['target']
        if f['auth']:
            assert f['key']==0 and f['addrdiv']==1
            value=s.qarma.sign_canonical48(value,s.blend(address,f['diversity']),*init.KEYS['IA'],algorithm='qarma5',version='base')
        if address in state.memory:assert registry.number(state,address)==value
        else:ctor.put(state,address,8,value)
        session.readonly.update((address+j,byte) for j,byte in enumerate(value.to_bytes(8,'little')))
        bindings.append(dict(loader_field=hex(address),fixup=f,value=hex(value)))
        if f['auth'] and f['target'] not in code:
            _,sec=kc.word(f['target']);fn=kc.function(f['target'],sec['member'])
            assert fn and int(fn['entry'],16)==f['target']
            bind(f['target']-B,int(fn['end'],16)-B)
    assert fixups[B+0x7b3ed90+0xa8]['target']==B+0x8613000
    # A concrete allocation stop is retained before the explicit fresh
    # postallocation contract. No provider bytes are read from the old fixture.
    native=session.call('provider native operator new typed allocator entry',registry.fresh(base,B+0x88b096c,{0:init.PROVIDER_SIZE},sp=0x752e00))
    assert native['stop']['kind']=='memory' and native['stop']['address']==B+0x7b51b5c,native['stop']
    session.grant(PROVIDER,init.PROVIDER_SIZE,'new provider zero postallocation storage')
    session.input(init.PROVIDER_META+0x24,4,1,'explicit existing AppleARMIODevice instance count')
    save(output/'fresh-provider-input.json.gz',session.state,registry.fresh(base,init.PROVIDER_CTOR,{0:PROVIDER},sp=0x754e00),parent=parent_link)
    made=session.call('new provider actual complete postallocation constructor',registry.fresh(base,init.PROVIDER_CTOR,{0:PROVIDER},sp=0x754e00))
    assert made['stop']==dict(kind='returned',pc=ctor.RETURN) and made['frame']['x'][0]==PROVIDER,made['stop']
    save(output/'constructed-provider.json.gz',session.state,made['frame'],parent=parent_link)
    initialized,addresses=provider_init(session)
    save(output/'initialized-provider.json.gz',session.state,initialized['frame'],parent=parent_link,provider_objects=addresses)
    before_start=registry.fresh(base,init.START,{0:ctor.OBJECT,1:PROVIDER},sp=0x753e00)
    save(output/'before-full-start.json.gz',session.state,before_start,parent=parent_link)
    strict=session.call('complete H11 start native guard boundary',before_start)
    assert strict['stop']['kind']=='memory' and strict['stop']['pc']==B+0x8eb30d4 and strict['stop']['address']==GUARD,strict['stop']
    save(output/'native-start-guard.json.gz',session.state,strict['frame'],parent=parent_link,pending_start_frame=strict['frame'],native_runtime_complete=False)
    session.grant(GUARD,8,'LAB early_random producer destination')
    produced=session.call('actual guard producer from explicit LAB early_random return',
        registry.fresh(base,B+0x814fe28,{0:0xfedcba9876543210},sp=0x754e00),boundary=B+0x814fe38)
    assert registry.number(session.state,GUARD)==0xfedcba9876540010
    static=[]
    for address,size,role in [(B+0x8036178,0xf88,'original formatter code and adjacent relative-offset jump table'),
        (B+0x7322354,32,'original /arm-io/ane%d formatter literal')]:
        data=bytes(image.raw_byte(address+j) for j in range(size))
        for j,value in enumerate(data):
            if address+j in session.state.memory:assert session.state.memory[address+j]==value
            else:session.state.memory[address+j]=value
        static.append(dict(address=hex(address),data_hex=data.hex(),role=role))
        session.readonly.update((address+j,value) for j,value in enumerate(data))
    # Existing target binding proves this exact __common S_ZEROFILL initializer.
    session.input(B+0xab51e58,4,0,'_doprnt_truncates target Mach-O static initializer; not live policy inference')
    frame=strict['frame']
    for iteration in range(20):
        r=session.call('complete start LAB guard continuation '+str(iteration),frame)
        stop=r['stop'];pc=stop['pc']
        # A real target log invocation is preserved first. The detached log
        # sink ABI has no driver/registry memory result and only returns X0=0.
        if stop['kind']=='system_register' and stop['operand']=='x4, cntvctss_el0':
            session.services.append(dict(service='explicit software log timestamp',pc=hex(pc),value=0x12345678))
            frame=registry.stepped(r,pc+4,{4:0x12345678});continue
        if stop['kind']=='unbound_code' and pc==B+0x85cbe54:
            session.services.append(dict(service='detached logging sink return ABI',entry=hex(pc),driver_memory_result=False))
            frame=registry.stepped(r,registers={0:0});continue
        if stop['kind']=='memory' and B+0x8036f18<=stop['address']<B+0x8037400:
            address,width=stop['address'],stop['width']
            data=bytes(image.raw_byte(address+j) for j in range(width))
            assert not any(address+j in fixups for j in range(width))
            for j,value in enumerate(data):session.state.memory[address+j]=value
            static.append(dict(address=hex(address),data_hex=data.hex(),role='actually read formatter relative-offset literal'))
            session.readonly.update((address+j,value) for j,value in enumerate(data))
            frame=r['frame'];continue
        if stop['kind']=='memory' and B+0x8036178<=pc<B+0x8036f18:
            address,width=stop['address'],stop['width']
            segment=next((seg for seg in parsed['segments'] if not seg['protection']&2 and
                seg['va']<=address and address+width<=seg['va']+seg['vsize']),None)
            if segment:
                data=bytes(image.raw_byte(address+j) for j in range(width))
                assert not any(address+j in fixups for j in range(width))
                for j,value in enumerate(data):session.state.memory[address+j]=value
                session.readonly.update((address+j,value) for j,value in enumerate(data))
                static.append(dict(address=hex(address),data_hex=data.hex(),role='actual formatter immutable segment read',segment=segment))
                frame=r['frame'];continue
        break
    assert r['stop']['kind']=='memory' and r['stop']['pc']==B+0x8eb1388 and r['stop']['address']==B+0xaba4208,r['stop']
    assert registry.number(session.state,ctor.OBJECT+0x1f0)==PROVIDER
    assert r['frame']['x'][0]==12
    save(output/'current-start.json.gz',session.state,r['frame'],parent=parent_link,
        strict_start_frame=strict['frame'],provider_objects=addresses,services=session.services,
        pending_provider_allocation=dict(frame=native['frame'],required=native['stop']),
        full_start_returned=False,initializer_returned=False,config_entered=False)
    source=dict(kernel=str(kernel),functions=functions,new_bindings=bindings,static_inputs=static,
        parent=parent_link,provider=hex(PROVIDER),provider_metadata=hex(init.PROVIDER_META),
        unified_profile=True,full_start_entry=hex(init.START),config_requires_initializer_return=True)
    (output/'source.json').write_text(json.dumps(source,indent=2)+'\n')
    report=dict(status='PASS_FULL_START_TO_INITIALIZER_DT_PLANE_BOUNDARY',new_original_instructions=sum(row['instructions'] for row in session.rows),
        phases=session.rows,provider_objects=addresses,driver=hex(ctor.OBJECT),
        driver_vptr_preserved=registry.number(session.state,ctor.OBJECT)==vptr,
        provider_published=all(ctor.OBJECT+0x1f0+j in session.state.written for j in range(8)),
        stop=r['stop'],full_start_entry_executed=True,initializer_reached_by_actual_start_call=True,
        initializer_returned=False,config_entered=False,old_guest_checks_reexecuted=0)
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:v for k,v in report.items() if k!='phases'},indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('kernel','artifacts','q','output'):p.add_argument('--'+name,type=Path,required=True)
    args=p.parse_args();run(**vars(args))
