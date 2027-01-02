"""Own fresh-driver Bus IODeviceTreeAlloc/makePlane and original consumer."""
import argparse,ast,copy,ctypes as C,gzip,json,subprocess,types
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
import driver_start as start
import matching_service as matching

registry,ctor,s,B=start.registry,start.ctor,start.s,start.B
LAB='same fresh H11 Bus IODeviceTree plane producer and original initializer consumer'
SLOT=B+0xaba4208


def save(path,state,frame,**extra):
    with gzip.open(path,'wt') as stream:json.dump(dict(LAB=LAB,frame=frame,memory=s.blocks(state.memory),
        trace=state.trace,written_ranges=state.snapshot_written(),keys={k:list(map(hex,v)) for k,v in start.init.KEYS.items()},**extra),stream,separators=(',',':'))


def load(path):
    return types.FunctionType(registry.load.__code__,dict(registry.load.__globals__,LAB=LAB))(path)


def restore(path):
    """Restore the exact caller Bus/Frame; native methods remain strict.

    No finite method services execute during restoration. The still-pending
    IODeviceTreeAlloc Frame is in published-plane.json.gz, independently of
    the H11 initializer's current Frame.
    """
    saved,state,frame=load(path)
    _,_,_,code=start.restore(path.parent.parent/'ane-driver-start/current-start.json.gz')
    source=json.loads((path.parent/'source.json').read_text())
    code.update((row['pc'],bytes.fromhex(row['bytes'])) for row in source['new_words'])
    return saved,state,frame,code


class Session(start.Session):
    call=types.FunctionType(start.Session.call.__code__,dict(start.Session.call.__globals__,save=save,load=load),argdefs=start.Session.call.__defaults__)
    def __init__(self,context,output):
        parent=dict(checkpoint='ane-driver-start/current-start.json.gz',consumer_frame=context['consumer'],
            driver=start.ctor.OBJECT,start_called_initializer=True)
        super().__init__(context['state'],context['consumer'],context['code'],output,parent)
        self.context=context;self.next_address=0xc00000;self.pool={};self.allocations=[];self.static=[]
        self.grant(0xd00000,0x10000,'new producer/helper stacks; original start/initializer stacks retained')
        # Exact existing pure constructor helper, without running nameMatching
        # or importing any completed factory state.
        tree=ast.parse(Path(matching.__file__).read_text())
        factory=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='create_factory_component')
        construct=next(n for n in factory.body if isinstance(n,ast.FunctionDef) and n.name=='construct')
        self.constructor_scope=dict(vars(matching),s=self.state,call=self.component_call,
            fresh=lambda pc,regs=None,sp=None:self.fresh(pc,regs,sp=0xd0bf00),
            services=self.services,RETURN=ctor.RETURN,step=registry.stepped)
        exec(compile(ast.fix_missing_locations(ast.Module(body=[construct],type_ignores=[])),
            str(matching.__file__)+':unchanged-pure-construct-helper','exec'),self.constructor_scope)
    def fresh(self,pc,regs=None,sp=0xd0ef00):
        return registry.fresh(self.base,B+pc,regs,sp)
    def component_call(self,name,frame,boundary=ctor.RETURN,override=None):
        if override is None:return self.call(name,frame,boundary)
        old=self.code;self.code=override
        try:return self.call(name,frame,boundary)
        finally:self.code=old
    def allocate(self,size,role):
        address=self.next_address;self.next_address+=(size+0xfff)&~0xfff
        self.grant(address,size,role);self.allocations.append(dict(address=address,size=size,role=role))
        return address
    def construct(self,kind):
        address=self.next_address
        # The reused helper grants its own zero storage at the actual native
        # allocation boundary, so reserve its address without pre-populating it.
        self.next_address+=0x1000
        self.constructor_scope.update(DICT=address,KEYSYM=address,VALUE=address)
        made=self.constructor_scope['construct']('dictionary' if kind=='dictionary' else 'key')
        self.allocations.append(dict(address=made,size=40 if kind=='dictionary' else 32,role='actual '+kind+' constructor'))
        return made
    def materialize(self,address,width,pc):
        cx=self.context;fixups=cx['fixups']
        selected=next((a for a in range(address-7,address+width) if a in fixups),None)
        tables=[(0x7a90c18,0x140),(0x7a912d0,0x170),(0x7a92ad0,0x1c0),
                (0x7a93d68,0x180),(0x7a9bdf0,0x400)]
        if selected is not None and any(B+lo<=selected<B+lo+size for lo,size in tables):
            f=fixups[selected];value=f['target']
            if f['auth']:
                assert f['key']==0
                modifier=s.blend(selected,f['diversity']) if f['addrdiv'] else f['diversity']
                value=s.qarma.sign_canonical48(value,modifier,*start.init.KEYS['IA'],algorithm='qarma5',version='base')
            data=value.to_bytes(8,'little');address=selected
            self.static.append(dict(address=hex(address),data_hex=data.hex(),fixup=f))
        else:
            segment=next((seg for seg in cx['parsed']['segments'] if not seg['protection']&2 and
                ('TEXT' in seg['name']) and
                seg['va']<=address and address+width<=seg['va']+seg['vsize']),None)
            if segment is None:return False
            if selected is not None:return False
            data=bytes(cx['image'].raw_byte(address+j) for j in range(width))
            self.static.append(dict(address=hex(address),data_hex=data.hex(),segment=segment['name']))
        for j,byte in enumerate(data):
            if address+j in self.state.memory:assert self.state.memory[address+j]==byte
            else:self.state.memory[address+j]=byte
            self.readonly[address+j]=byte
        return True
    def parse_view(self,view):
        # Use the parent Bus's already target-produced DLUT and storage; run
        # only a new declaration parser input, never old DLUT/driver cases.
        import sys
        sys.path.insert(0,str(ctor.ROOT/'research/typed_heap'))
        import sep_views as typed
        raw=bytes(self.context['image'].raw_byte(view+0x28+j) for j in range(8))
        flags,size=int.from_bytes(raw[:4],'little'),int.from_bytes(raw[4:],'little')
        assert not flags&0x8000 and size in (0x28,0x40)
        for j,byte in enumerate(raw):
            assert view+0x28+j not in self.state.memory
            self.state.memory[view+0x28+j]=byte
        count=self.allocate(8,'new parser count argument');ctor.put(self.state,count,8,0)
        reference=copy.deepcopy(self.state)
        args=[1,view,view+0x40,count,0,0]
        r=self.drive('actual new typed declaration parser',self.fresh(0x872ee28,dict(enumerate(args)),sp=0xd0bf00))
        assert r['stop']==dict(kind='returned',pc=ctor.RETURN),r['stop']
        c=typed.readable(reference,1,args,self.output.parent/'ane-driver-registry/typed-views/sep_views.so')
        assert c==dict(status=1,required=None),c
        persistent=lambda st:{a:b for a,b in st.memory.items() if not 0xd00000<=a<0xd10000}
        assert persistent(reference)==persistent(self.state)
        self.services.append(dict(service='new pre-ingestion compiler declaration -> actual parser; independent C full RAM equal',
            view=hex(view),raw_fields=raw.hex(),old_DLUT_reexecuted=False,zone_statistics='absent'))
    def native_probe(self,label,frame):
        pc=frame['pc'];_,sec=self.context['kc'].word(pc);fn=self.context['kc'].function(pc,sec['member'])
        assert fn and int(fn['entry'],16)==pc,(hex(pc),fn)
        old=dict(self.code);self.context['bind'](pc,int(fn['end'],16))
        try:
            for index in range(20):
                r=self.call(label+' '+str(index),frame);stop=r['stop'];pc=stop['pc']
                if stop['kind']=='unbound_code' or (stop['kind']=='unicorn_error' and 'FETCH_UNMAPPED' in stop.get('error','')):
                    word,section=self.context['kc'].word(pc)
                    if word is not None:
                        method=self.context['kc'].function(pc,section['member'])
                        if method:
                            self.context['bind'](pc,int(method['end'],16));frame=r['frame'];continue
                return r
            raise RuntimeError('native dependency probe code budget')
        finally:self.code.clear();self.code.update(old)
    def drive(self,label,frame,boundary=ctor.RETURN):
        for index in range(500):
            r=self.call(label+' '+str(index),frame,boundary);stop=r['stop'];pc=stop['pc']
            if stop['kind']=='write_storage' and (
                B+0xaba2000<=stop['address']<B+0xaba5000 or
                B+0xabf7c18<=stop['address']<B+0xabf7c30):
                self.grant(stop['address'],stop['width'],'exact actual global publisher destination storage')
                frame=r['frame'];continue
            if stop['kind']=='memory' and self.materialize(stop['address'],stop['width'],pc):
                frame=r['frame'];continue
            if (stop['kind']=='unbound_code' or (stop['kind']=='unicorn_error' and
                    'FETCH_UNMAPPED' in stop.get('error',''))) and pc not in (B+0x85c0828,B+0x85c0bac,B+0x8026c54,B+0x80275fc,B+0x802dc10,B+0x802dcbc,B+0x802e72c,B+0x7ffd9f0):
                actual,sec=self.context['kc'].word(pc)
                if actual is not None:
                    fn=self.context['kc'].function(pc,sec['member'])
                    if fn:
                        self.context['bind'](pc,int(fn['end'],16));frame=r['frame'];continue
            if stop['kind']=='system_register' and 'tpidr_el1' in stop['operand']:
                # Symbol pool calls are retained at their genuine native SMR
                # entry boundary. The enclosing withCString call uses a finite
                # local intern service, never a simulated native SMR result.
                if (B+0x802b5d0<=pc<B+0x802b6c4 or B+0x85fa8ac<=pc<B+0x85fa9b0 or
                        B+0x85fb000<=pc<B+0x85fb490):
                    reg=int(stop['operand'].split(',')[0][1:])
                    self.services.append(dict(service='existing explicit software thread record',pc=hex(pc),thread=registry.THREAD))
                    frame=registry.stepped(r,pc+4,{reg:registry.THREAD});continue
                return r
            if stop['kind']=='unbound_code' and pc==B+0x80275fc:
                probe=self.native_probe('native zone allocator dependency',r['frame'])
                assert probe['stop']['kind']=='memory',probe['stop']
                zone=r['frame']['x'][0];sizes={B+0x7ad6ee0:4,B+0x7ad6f20:0x58,B+0x7ad6f60:4}
                assert zone in sizes,hex(zone)
                address=self.allocate(sizes[zone],'fresh registry lock attr/group native-zone return ABI')
                frame=registry.stepped(r,registers={0:address});continue
            if stop['kind']=='unbound_code' and pc==B+0x7ffd9f0:
                self.services.append(dict(service='detached local lock-group ID return ABI',entry=hex(pc),value=2))
                frame=registry.stepped(r,registers={0:2});continue
            if stop['kind']=='unbound_code' and pc in (B+0x802dc10,B+0x802dcbc,B+0x802e72c):
                if B+0xabf7c20 not in self.state.memory:return r
                # Preserve the actual lock/CPU boundary, then use the same
                # explicit detached single-thread method service as init.
                probe=self.native_probe('native registry rwlock dependency',r['frame'])
                self.services.append(dict(service='finite detached single-thread registry rwlock method-return ABI',
                    entry=hex(pc),lock=r['frame']['x'][0],native_stop=probe['stop']))
                frame=registry.stepped(r,registers={0:0});continue
            if stop['kind']=='memory' and stop['address'] in (B+0x79d1c48,B+0x79d1cc0):
                self.input(stop['address'],4,0,'explicit detached default lock/group attribute policy')
                frame=r['frame'];continue
            if stop['kind']=='memory' and stop['address']==B+0xab3f2a0:
                initial=int.from_bytes(bytes(self.context['image'].raw_byte(B+0xab3f2a0+j) for j in range(8)),'little')
                assert initial==0x1000000ff,hex(initial)
                self.input(B+0xab3f2a0,8,initial,'explicit cold gIORegistryLastID declaration; actual initialize increments it')
                frame=r['frame'];continue
            if stop['kind']=='memory' and stop['address']==B+0x7aa34c8:
                self.input(stop['address'],8,0,'explicit detached gIOKitTrace-disabled policy; native runtime input unknown')
                frame=r['frame'];continue
            if stop['kind']=='memory' and pc==B+0x85fb184 and stop['address']==B+0xaba1730:
                self.services.append(dict(service='finite OSDictionary superclass value ABI: OSCollection',
                    native_stop=stop,source='XNU OSDictionary : public OSCollection; no metaclass RAM supplied',
                    consumer=hex(B+0x85fb17c),value=hex(B+0xaba1940)))
                frame=registry.stepped(r,B+0x85fb17c,{0:B+0xaba1940});continue
            if stop['kind']=='memory' and pc==B+0x85f8b40:
                self.services.append(dict(service='explicit detached iterator allocation-failure return ABI',native_stop=stop))
                frame=registry.stepped(r,B+0x85f8b64,{0:0});continue
            if stop['kind']=='memory' and pc in (B+0x85c1824,B+0x85c1998):
                self.services.append(dict(service='explicit nonpermanent component symbol policy',native_stop=stop))
                frame=registry.stepped(r,B+(0x85c1830 if pc==B+0x85c1824 else 0x85c19ec),{23:0});continue
            if stop['kind']=='memory' and pc in (B+0x85c1880,B+0x85c19f4):
                made=self.construct('symbol')
                frame=registry.stepped(r,B+(0x85c18a4 if pc==B+0x85c1880 else 0x85c1a18),{0:made});continue
            if stop['kind']=='memory' and pc==B+0x85bfee0 and stop['address']==B+0xaba19b4:
                self.input(B+0xaba19b4,4,1,'detached existing OSString parent instance counter');frame=r['frame'];continue
            if stop['kind']=='unbound_code' and pc==B+0x8026c54:
                size=r['frame']['x'][1];assert 0<size<=0x4000,size
                address=self.allocate(size,'fresh exact-sized kalloc buffer service')
                frame=registry.stepped(r,registers={0:address,1:size});continue
            if stop['kind']=='memory' and pc==B+0x802711c:
                view=r['frame']['x'][0];size=registry.number(self.state,view+0x2c,4)&0xffffff
                address=self.allocate(size,'fresh typed allocator-return '+hex(view))
                frame=registry.stepped(r,B+0x8027164,{0:address});continue
            if stop['kind']=='memory' and pc in (B+0x85fde6c,B+0x85fdadc):
                self.parse_view(B+(0x7ae55a0 if pc==B+0x85fde6c else 0x7ae5560));frame=r['frame'];continue
            if stop['kind']=='memory' and stop['address'] in (B+0xaba38c0,B+0xaba219c,B+0xaba2214):
                address=stop['address'];self.input(address,stop['width'],0 if address==B+0xaba38c0 else 1,
                    'fresh allocation accounting' if address==B+0xaba38c0 else 'detached existing metaclass instance counter')
                frame=r['frame'];continue
            if stop['kind']=='memory' and pc in (B+0x85fb564,B+0x85fb65c,B+0x85fdb78):
                made=self.construct('dictionary')
                resumes={B+0x85fb564:B+0x85fb588,B+0x85fb65c:B+0x85fb680,B+0x85fdb78:B+0x85fdb9c}
                frame=registry.stepped(r,resumes[pc],{0:made});continue
            return r
        raise RuntimeError('new DeviceTree method service budget exhausted')


def build(kernel,q,output):
    kc=ctor.KC(kernel);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    parent,state,consumer,code=start.restore(q/'ane-driver-start/current-start.json.gz')
    _,parsed,image,fixups=registry.image_binding(kernel)
    words={};functions=[]
    def bind(entry,end=None):
        if end is None:
            _,sec=kc.word(entry);fn=kc.function(entry,sec['member'])
            assert fn and int(fn['entry'],16)==entry,(hex(entry),fn)
            end=int(fn['end'],16)
        rows=[]
        for pc in range(entry,end,4):
            raw,sec=kc.word(pc);assert raw is not None
            code[pc]=raw;i=next(cs.disasm(raw,pc))
            row=dict(pc=pc,bytes=raw.hex(),op=i.mnemonic,operands=i.op_str,member=sec['member'])
            words[pc]=row;rows.append(row)
        functions.append(dict(entry=hex(entry),end=hex(end),words=rows))
    for entry in (0x85ef82c,0x85fdd6c,0x85f53b8,0x85c191c,0x85c17b0,0x85c0828,
                  0x85c0bac,0x85bfe90,0x8125fcc,0x7fc68c0,
                  0x7fc6820,0x7fc0a50,0x872ee28):bind(B+entry)
    bind(B+0x85bfaf8,B+0x85bfb50);bind(B+0x85bfb50,B+0x85bfb80)
    publishers=[]
    for pc in range(B+0x85fb000,B+0x85fdd6c,4):
        raw,_=kc.word(pc);i=next(cs.disasm(raw,pc))
        if i.mnemonic=='str' and '#0xc20]' in i.op_str:
            fn=kc.function(pc,'com.apple.kernel');publishers.append(dict(pc=hex(pc),op=i.op_str,function=fn))
            bind(int(fn['entry'],16),int(fn['end'],16))
    (output/'registry-publishers.json').write_text(json.dumps(publishers,indent=2)+'\n')
    (output/'target.asm').write_text('\n'.join(hex(row['pc'])+' '+row['bytes']+' '+row['op']+' '+row['operands'] for row in words.values())+'\n')
    (output/'source.json').write_text(json.dumps(dict(kernel=str(kernel),functions=functions),indent=2)+'\n')
    return dict(kc=kc,state=state,consumer=consumer,parent=parent,code=code,parsed=parsed,image=image,fixups=fixups,bind=bind,words=words,functions=functions)


def run(kernel,artifacts,q,output):
    assert (output/'experiment.json').exists()
    context=build(kernel,q,output);session=Session(context,output)
    # Keep the original symbol pool frames, while entering finite services at
    # these exact native method entries. No global pool/seed is supplied.
    find={a:w for a,w in context['code'].items() if B+0x85c0828<=a<B+0x85c0bac}
    insert={a:w for a,w in context['code'].items() if B+0x85c0bac<=a<B+0x85c0d00}
    for a in list(find)+list(insert):context['code'].pop(a,None)
    # A wrapper drives native find/insert probes and resumes their real caller
    # at the explicit finite local pool method-return ABI.
    outer_drive=session.drive
    def drive(label,frame,boundary=ctor.RETURN):
        for iteration in range(100):
            r=outer_drive(label+' component '+str(iteration),frame,boundary);stop=r['stop'];pc=stop['pc']
            if stop['kind']=='unbound_code' and pc in (B+0x85c0828,B+0x85c0bac):
                nativecode=dict(session.code);nativecode.update(find if pc==B+0x85c0828 else insert)
                probe=session.component_call('native symbol '+('find' if pc==B+0x85c0828 else 'insert'),r['frame'],override=nativecode)
                if pc==B+0x85c0828:
                    assert probe['stop']['kind']=='system_register',probe['stop']
                    text=matching.cstring(session.state,r['frame']['x'][1]).decode();value=session.pool.get(text,0)
                    session.services.append(dict(service='finite local symbol lookup',text=text,result=value,native_stop=probe['stop']))
                else:
                    assert probe['stop']['kind']=='memory',probe['stop']
                    tag=session.component_call('actual symbol hashed flag to native SMR boundary',registry.stepped(probe,B+0x85c0bf0),override=nativecode)
                    assert tag['stop']['kind']=='system_register',tag['stop']
                    text=matching.cstring(session.state,r['frame']['x'][2]).decode()
                    session.pool[text]=registry.number(session.state,r['frame']['x'][1]);value=0
                    session.services.append(dict(service='finite local symbol insert',text=text,symbol=session.pool[text],native_stop=probe['stop'],SMR_stop=tag['stop']))
                frame=registry.stepped(r,registers={0:value});continue
            return r
        raise RuntimeError('finite intern service budget')
    session.drive=drive
    # Remove native pool/allocator opcodes from auto-binding's candidates.
    session.context['native_pool_entries']={B+0x85c0828,B+0x85c0bac}
    frame=session.fresh(0x85ef82c,{0:0},sp=0xd07f00)
    r=session.drive('full IODeviceTreeAlloc plane prefix',frame,boundary=B+0x85ef898)
    if r['stop']==dict(kind='unbound_code',pc=B+0x802dc10):
        pending=r['frame']
        # Real bootstrap output storage and cold input ABI, not final root or
        # plane pointers. initialize constructs and publishes both itself.
        for address,size,role in [(B+0xabf7c18,8,'fresh gRegistryRoot cold input/output slot'),
            (B+0xabf7c20,8,'gIORegistryPlanes publisher output storage'),
            (B+0xabf7c28,4,'fresh registry generation counter'),
            (B+0xaba21a0,16,'actual registry rwlock initializer output storage')]:
            session.grant(address,size,role)
        r=session.drive('complete IORegistryEntry initialize producer',session.fresh(0x85fd9c8,sp=0xd0df00))
        if r['stop']==dict(kind='returned',pc=ctor.RETURN):
            save(output/'registry-initialized.json.gz',session.state,r['frame'],parent=session.parent,
                pending_plane_frame=pending,consumer_frame=context['consumer'])
            r=session.drive('resume actual makePlane and gIODTPlane publisher',pending,boundary=B+0x85ef898)
    if r['stop']==dict(kind='returned',pc=B+0x85ef898):
        save(output/'published-plane.json.gz',session.state,r['frame'],parent=session.parent,
            consumer_frame=context['consumer'],services=session.services,pool=session.pool,
            allocations=session.allocations,continuation='IODeviceTreeAlloc paused before dtTop import; original H11 consumer follows')
        r=session.drive('original H11 initializer reads new plane and parses path',context['consumer'])
    save(output/'current.json.gz',session.state,r['frame'],parent=session.parent,
        consumer_frame=context['consumer'],services=session.services,pool=session.pool,allocations=session.allocations,result=r)
    source=dict(kernel=str(kernel),functions=context['functions'],new_words=list(context['words'].values()),
        static=session.static,parent='ane-driver-start/current-start.json.gz',pure_constructor_helper='matching_service.create_factory_component.construct')
    (output/'source.json').write_text(json.dumps(source,indent=2)+'\n')
    (output/'checks.json').write_text(json.dumps(dict(status='NEW_BOUNDARY',phases=session.rows,
        instructions=sum(row['instructions'] for row in session.rows),stop=r['stop'],pool=session.pool,
        allocations=session.allocations,old_checks_reexecuted=0),indent=2)+'\n')
    print(json.dumps(dict(stop=r['stop'],pool=session.pool),indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('kernel','artifacts','q','output'):p.add_argument('--'+name,type=Path,required=True)
    args=p.parse_args();args.output.mkdir(parents=True,exist_ok=True);run(**vars(args))
