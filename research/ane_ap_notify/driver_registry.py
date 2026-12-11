"""Resume the unified H11ANEIn init on its own Bus; explicit fresh services."""
import argparse,copy,ctypes as C,gzip,json,subprocess,sys,types
from pathlib import Path
import driver_initialization as init

ctor,s,B=init.ctor,init.ctor.s,init.B
sys.path.insert(0,str(ctor.ROOT/'research/avd'))
from accessor import NeedInput as AVDNeedInput
from registry_object import raw_target
from general_descriptor_build import image_binding

REGEXP,GROUP,LOCK,THREAD=0x4d0000,0x4d1000,0x4d2000,0x4d3000
PROPERTY,REGISTRY,PROPDATA,REGDATA,SERVICEEXP=0x4e0000,0x4e1000,0x4e2000,0x4e3000,0x4e4000
COUNT,SCRATCH=0x4f0000,0x4f1000
RETURN=ctor.RETURN
LAB='same-Bus H11ANEIn registry initialization, explicit fresh allocation and detached lock services'
VIEWS=[(B+0x7ae55e0,'IORegistryEntry::ExpansionData',0x64,0x20),
       (B+0x7ae54a0,'_IORecursiveLock',0x64,0x28),
       (B+0x7ae5aa0,'IOService::ExpansionData',0x64,0x40)]


class NeedInput(s.NeedInput,AVDNeedInput):
    def __init__(self,kind,**fields):
        self.detail=dict(kind=kind,**fields);Exception.__init__(self,str(self.detail))


class State(ctor.State):
    """Same RAM dictionary and persistent target-write provenance."""
    def load(self,address,width,pc):
        try:return super().load(address,width,pc)
        except s.NeedInput as exc:raise NeedInput(**exc.detail) from exc
    def store(self,address,width,value,pc):
        try:return super().store(address,width,value,pc)
        except s.NeedInput as exc:raise NeedInput(**exc.detail) from exc
    def authenticate(self,key,raw,modifier,pc):
        value,ok=s.authenticate48(raw,modifier,*self.pac_keys[key],algorithm='qarma5',version='base')
        if not ok:raise NeedInput('authentication',pc=pc,key=key,raw=raw,modifier=modifier)
        self.trace.append(dict(op='authentication_input',pc=pc,key=key,raw=raw,modifier=modifier,result=value))
        return value
    def snapshot_memory(self):return s.blocks(self.memory)


def raw_frame(frame):
    number=lambda value:int(value,0) if isinstance(value,str) else int(value)
    packed=bytes.fromhex(frame['q'])
    return dict(x=[number(v) for v in frame['x']],q=[int.from_bytes(packed[j*16:j*16+16],'little') for j in range(32)],
        pc=number(frame['pc']),sp=number(frame['sp']),nzcv=number(frame['nzcv'])<<28,fpcr=0,fpsr=0)


def fresh(base,entry,args=None,sp=0x755e00):
    frame=copy.deepcopy(base);frame['pc']=entry;frame['sp']=sp;frame['x'][30]=RETURN
    for reg,value in (args or {}).items():frame['x'][reg]=value
    return frame


def stepped(result,pc=None,registers=None):
    frame=copy.deepcopy(result['frame']);frame['pc']=frame['x'][30] if pc is None else pc
    for reg,value in (registers or {}).items():frame['x'][reg]=value
    return frame


def save(path,state,frame,**extra):
    with gzip.open(path,'wt') as stream:
        json.dump(dict(LAB=LAB,frame=frame,memory=s.blocks(state.memory),trace=state.trace,
            written_ranges=state.snapshot_written(),keys={k:list(map(hex,v)) for k,v in init.KEYS.items()},
            **extra),stream,separators=(',',':'))


def load(path):
    with gzip.open(path,'rt') as stream:saved=json.load(stream)
    assert saved['LAB']==LAB
    state=State(source={},trace=saved['trace']);state.pac_keys=init.KEYS
    for row in saved['memory']:
        start=int(row['address'],16)
        state.memory.update((start+j,value) for j,value in enumerate(bytes.fromhex(row['data_hex'])))
    state.restore_written(saved['written_ranges'])
    return saved,state,saved['frame']


def number(state,address,width=8):return int.from_bytes(bytes(state.memory[address+j] for j in range(width)),'little')


def build_code(kernel,previous_source,output):
    kc=ctor.KC(kernel);_,_,image,fixups=image_binding(kernel)
    code={};words={}
    # Reuse recovered AVD registry method code only, never its memory/results.
    q=output.parent
    for file in [q/'avd-registry-object/target-bindings.json',q/'avd-device-memory-publish/target-bindings.json',
                 q/'avd-resource-registry/target-bindings.json']:
        for row in json.loads(file.read_text())['new_words']:
            address=row['pc'];actual,section=kc.word(address)
            assert actual is not None
            code[address]=actual
            words[address]=dict(pc=address,bytes=actual.hex(),member=section['member'])
    for fn in previous_source['functions']:
        for row in fn['words']:
            address=int(row[0],16);actual,section=kc.word(address)
            code[address]=actual;words[address]=dict(pc=address,bytes=actual.hex(),member=section['member'])
    def bind(start,end=None):
        if end is None:
            fn=kc.function(start,'com.apple.kernel');assert fn and int(fn['entry'],16)==start,hex(start)
            end=int(fn['end'],16)
        for address in range(start,end,4):
            actual,section=kc.word(address);assert actual is not None
            code[address]=actual;words[address]=dict(pc=address,bytes=actual.hex(),member=section['member'])
    for start in [0x85fb490,0x8613000,0x85edf24,0x8589d3c,0x8588eec,0x8582448,
                  0x8027108,0x802b5d0,0x8125fcc,0x85fa8ac,0x8587dcc,
                  0x7fc68c0,0x7fc0a50]:bind(B+start)
    bind(B+0x85ec000,B+0x85ec008)
    # Preserve these real native service entry Frames, rather than entering
    # unrelated scheduler/SMR/allocator domains with invented global RAM.
    for lo,hi in [(0x8026c54,0x8026c8c),(0x7ffd9f0,0x7ffdb00),
                  (0x802dcbc,0x802dd00),(0x802e72c,0x802e790)]:
        for address in range(B+lo,B+hi,4):code.pop(address,None)
    for page in (0x8026000,0x7ffd000,0x802d000,0x802e000):
        code.setdefault(B+page,b'') # map entry page; no service instruction stub
    fields=[]
    for table,slots in [(B+0x7a912d0,[0x20,0x28,0x48,0x50,0x58,0xa8,0xc0,0xd0,0xf0,0x128]),
                        (ctor.VTABLE,[0x108,0x1a8])]:
        for offset in slots:
            address=table+offset;f=fixups[address]
            assert f['auth'] and f['key']==0 and f['addrdiv']==1
            value=s.qarma.sign_canonical48(f['target'],s.blend(address,f['diversity']),*init.KEYS['IA'],algorithm='qarma5',version='base')
            fields.append(dict(address=address,value=value,fixup=f))
            if B+0x8500000<=f['target']<B+0x8700000:bind(f['target'])
    declarations=[]
    for address,name,flags,size in VIEWS:
        actual=bytes(image.raw_byte(address+0x28+j) for j in range(8))
        assert actual==flags.to_bytes(4,'little')+size.to_bytes(4,'little')
        declarations.append(dict(address=hex(address),role=name,flags=flags,size=size,
            literal='site.ExpansionData' if 'ExpansionData' in name else 'site._IORecursiveLock',
            source='target callsite and public matching type; fixed pre-ingestion compiler declaration'))
    source=dict(kernel=str(kernel),code_words=len(words),new_words=list(words.values()),fixups=fields,
        declarations=declarations,flags_writer=hex(B+0x872ef08),size_index_writer=hex(B+0x872ef28),
        zone_assignment_writer=hex(B+0x8026b28),native_zone_state='absent',
        IOLockGroup_publisher=hex(B+0x85ec004),group_constructor=hex(B+0x802b5d0),
        functional_services='explicit fresh postallocation storage, class counter, local group ID, software thread and detached rwlock',
        original_native_init_stop=dict(pc=hex(B+0x85fb4b8),address=hex(B+0x7ae5608)))
    (output/'source.json').write_text(json.dumps(source,indent=2)+'\n')
    return code,fields,source,image


class Session:
    def __init__(self,state,base,code,output):
        self.state,self.base,self.code,self.output=state,base,code,output
        self.rows=[];self.services=[];self.index=0;self.readonly={}
    def grant(self,address,size,role):
        assert all(address+j not in self.state.memory for j in range(size)),(role,hex(address))
        self.state.memory.update((address+j,0) for j in range(size))
        self.services.append(dict(service='fresh_zero_storage_ABI',address=hex(address),size=size,role=role))
    def input(self,address,width,value,role):
        assert all(address+j not in self.state.memory for j in range(width)),(role,hex(address))
        ctor.put(self.state,address,width,value)
        self.services.append(dict(service='explicit_function_input',address=hex(address),width=width,value=hex(value),role=role))
    def call(self,label,frame,boundary=RETURN):
        path=self.output/('phase-%03d.json.gz'%self.index);self.index+=1
        self.state.trace=[]
        cached=None
        if path.exists():
            old,restored,returned=load(path)
            assert old['label']==label and old['incoming_frame']==frame
            stop=old['result']['stop']
            if (stop['kind']!='unicorn_error' and not(stop['kind']=='unbound_code' and stop['pc'] in self.code)
                and not(stop['kind']=='memory' and stop['first_missing'] in self.readonly)):cached=(old,restored)
        if cached is not None:
            old,restored=cached
            # Restore this component's own exact continuation checkpoint.
            self.state=restored;r=old['result']
        else:
            for a,value in self.readonly.items():
                if a in self.state.memory:assert self.state.memory[a]==value
                else:self.state.memory[a]=value
            r=raw_target(self.code,frame,self.state,boundary=boundary)
            save(path,self.state,r['frame'],label=label,incoming_frame=frame,result={k:v for k,v in r.items() if k!='memory'},
                native_lifecycle_complete=False)
        self.rows.append(dict(label=label,checkpoint=path.name,instructions=r['retired_instructions'],stop=r['stop']))
        print(label+': '+str(r['stop']),flush=True)
        return r
    def construct_dictionary(self,address,label):
        native=self.call(label+' native allocation',fresh(self.base,B+0x8589d3c))
        assert native['stop']['kind']=='memory' and native['stop']['pc']==B+0x8589d50,native['stop']
        self.grant(address,0x28,label)
        if B+0xaba1744 not in self.state.memory:self.input(B+0xaba1744,4,1,'fresh dictionary existing-instance counter')
        made=self.call(label+' original postallocation constructor',stepped(native,B+0x8589d94,{0:address}))
        assert made['stop']==dict(kind='returned',pc=RETURN)
        return address
    def group(self):
        self.grant(GROUP,0x58,'lck_grp_t for explicit detached IOKit group component')
        self.grant(THREAD,0x500,'software thread record')
        ctor.put(self.state,THREAD+0x4a0,4,0x17)
        frame=fresh(self.base,B+0x802b5d0,{0:GROUP,1:B+0x70a3687,2:0},sp=0x756e00)
        r=self.call('actual fresh IOKit lock-group constructor native config stop',frame)
        assert r['stop']['kind']=='memory' and r['stop']['address']==B+0x7a92e04,r['stop']
        self.input(B+0x7a92e04,4,4,'explicit detached lock mode=4, enabling real CASA/CASL path')
        self.input(B+0xab2c400,8,0,'fresh detached group-list mutex owner storage')
        r=self.drive('actual lock group CASA ID and CASL',r['frame'])
        assert r['stop']==dict(kind='returned',pc=RETURN),r['stop']
        assert number(self.state,GROUP+4,4)==1
        self.input(B+0xaba20b8,8,0,'fresh IOLockGroup publisher output storage, not a provided group pointer')
        r=self.call('actual IOLibInit group pointer publisher',fresh(self.base,B+0x85ec000,{0:GROUP}),boundary=B+0x85ec008)
        assert number(self.state,B+0xaba20b8)==GROUP
    def drive(self,label,frame):
        for iteration in range(60):
            r=self.call(label+' '+str(iteration),frame);stop=r['stop'];pc=stop['pc']
            if stop['kind']=='system_register' and 'tpidr_el1' in stop['operand']:
                reg=int(stop['operand'].split(',')[0][1:]);frame=stepped(r,pc+4,{reg:THREAD})
                self.services.append(dict(service='explicit_software_TPIDR_EL1',pc=hex(pc),thread=hex(THREAD)));continue
            if stop['kind']=='unbound_code' and pc==B+0x7ffd9f0:
                frame=stepped(r,registers={0:1});self.services.append(dict(service='detached_local_group_ID_return_ABI',value=1,native_entry=hex(pc)));continue
            if stop['kind']=='memory' and pc==B+0x85edf38:
                self.group();frame=r['frame'];continue
            if stop['kind']=='memory' and pc==B+0x802711c:
                view=r['frame']['x'][0]
                addresses={B+0x7ae55e0:(REGEXP,0x20),B+0x7ae54a0:(LOCK,0x28),B+0x7ae5aa0:(SERVICEEXP,0x40)}
                assert view in addresses,(hex(view),stop)
                address,size=addresses[view];self.grant(address,size,'typed allocator-return ABI for '+hex(view))
                frame=stepped(r,B+0x8027164,{0:address});continue
            if stop['kind']=='memory' and pc in (B+0x85fb564,B+0x85fb65c):
                address=PROPERTY if pc==B+0x85fb564 else REGISTRY
                self.construct_dictionary(address,'property dictionary' if address==PROPERTY else 'registry dictionary')
                frame=stepped(r,B+(0x85fb588 if address==PROPERTY else 0x85fb680),{0:address});continue
            if stop['kind']=='unbound_code' and pc==B+0x8026c54:
                size=r['frame']['x'][1];assert size==64,(size,r['frame'])
                address=PROPDATA if r['frame']['x'][19]==PROPERTY else REGDATA
                assert r['frame']['x'][19] in (PROPERTY,REGISTRY)
                self.grant(address,size,'fresh dictionary entry buffer allocator-return ABI')
                frame=stepped(r,registers={0:address,1:size});continue
            if stop['kind']=='memory' and pc==B+0x8588f6c and stop['address']==B+0xaba38b8:
                self.input(B+0xaba38b8,8,0,'fresh detached container byte accounting');frame=r['frame'];continue
            if stop['kind']=='memory' and pc==B+0x85fb718:
                self.input(B+0xaba4298,8,0,'explicit optional-name bootstrap key absent in this detached registry component')
                frame=r['frame'];continue
            if stop['kind']=='unbound_code' and pc in (B+0x802dcbc,B+0x802e72c):
                frame=stepped(r,registers={0:0});self.services.append(dict(service='finite_detached_registry_rwlock',native_entry=hex(pc)));continue
            if stop['kind']=='memory' and pc==B+0x85f8b40:
                frame=stepped(r,B+0x85f8b64,{0:0});self.services.append(dict(service='explicit_detached_iterator_allocation_failure',native_pc=hex(pc)));continue
            return r
        raise RuntimeError('new registry service budget exhausted')


def typed_views(kernel,artifacts,output,state,base,session):
    target=output/'typed-views';target.mkdir(exist_ok=True)
    sys.path.insert(0,str(ctor.ROOT/'research/typed_heap'))
    import sep_views as typed
    source=types.FunctionType(typed.build.__code__,dict(typed.build.__globals__,VIEWS=VIEWS))(kernel,artifacts,target)
    # Producer inputs on this same State. No prior LUT/parser/zone RAM is read.
    for address,size in [(typed.DLUT,0x800),(typed.SEED,4),(COUNT,8),(SCRATCH,64),
                         (typed.BUFFER,8),(typed.CAPACITY,8)]:
        assert all(address+j not in state.memory for j in range(size))
        state.memory.update((address+j,0xcc) for j in range(size))
    ctor.put(state,COUNT,8,0);ctor.put(state,typed.BUFFER,8,SCRATCH);ctor.put(state,typed.CAPACITY,8,8)
    cfg=int(source['config_address'],16)
    for j,value in enumerate(bytes.fromhex(source['config_bytes'])):
        assert cfg+j not in state.memory;state.memory[cfg+j]=value
    for address,name,flags,size in VIEWS:
        ctor.put(state,address+0x28,4,flags);ctor.put(state,address+0x2c,4,size)
    abi=s.load_abi(artifacts);words=[w for fn in source['functions'] for w in fn['words']]
    sites={int(w[0],16):(int.from_bytes(bytes.fromhex(w[1]),'little'),w[2]) for w in words if w[2] in ('pacibsp','retab')}
    for label,entry,args,mode,boundary in [('new-seed full DLUT producer',typed.DLUT_ENTRY,[0x83f1c2d4,0,0,0,0,0],0,typed.DLUT_END)]+[
        ('parse '+name,typed.COPY,[1,address,address+0x40,COUNT,0,0],1,RETURN) for address,name,flags,size in VIEWS]:
        state.trace=[];reference=copy.deepcopy(state)
        compact=abi.Frame();compact.x[:]=[0]*31;compact.x[:6]=args;compact.x[30]=RETURN
        compact.sp,compact.pc,compact.nzcv=0x756e00,entry,9
        bus=ctor.Bus(state);arch=init.Architecture(state,sites,init.KEYS)
        engine=abi.Native(bus,arch,compact,target/'map/map.so');engine.run(boundary)
        assert compact.error==0 and compact.pc==boundary,s.snapshot(compact)
        library=C.CDLL(str(target/'map/map.so'));library.r77_current_step.restype=s.U
        steps=int(library.r77_current_step())
        c=typed.readable(reference,mode,args,target/'sep_views.so');assert c==dict(status=1,required=None),c
        persistent=lambda st:{a:v for a,v in st.memory.items() if not 0x740000<=a<0x758000}
        assert persistent(reference)==persistent(state),'typed producer independent C RAM'
        ordered=lambda st:[r for r in st.trace if not 0x740000<=r['address']<0x758000]
        assert ordered(reference)==ordered(state),'typed producer independent C ordered reads/writes'
        session.rows.append(dict(label=label,instructions=steps,original_bound_machine=True,independent_C_equal=True))
        print(label+': original words + C PASS '+str(steps),flush=True)
    for address,name,flags,size in VIEWS:
        assert number(state,address+0x28,4)==flags|0x8000
        assert not any(address+j in state.memory for j in range(16)),'zone/statistics stay absent'
    session.services.append(dict(service='fresh typed declarations consumed by actual target parser on same State',
        native_live_view_state='absent',zone_statistics='absent',new_software_seed='0x83f1c2d4'))


def run(kernel,artifacts,q,output):
    output.mkdir(parents=True,exist_ok=True);assert (output/'experiment.json').exists()
    previous=q/'ane-driver-initialization/real-H11-init-to-registry-runtime-flags.json.gz'
    previous_source=json.loads((previous.parent/'source.json').read_text())
    code,fields,source,image=build_code(kernel,previous_source,output)
    prepared=output/'typed-ready.json.gz'
    if prepared.exists():
        saved,state,base=load(prepared);session=Session(state,base,code,output)
        session.rows=saved['producer_rows'];session.services=saved['services']
    else:
        old,state,abi,compact,bus,arch=init.load_checkpoint(previous,artifacts)
        assert compact.pc==B+0x85fb4b8
        state.__class__=State;state.pac_keys=init.KEYS
        base=raw_frame(old['frame']);session=Session(state,base,code,output)
        session.grant(0x750000,0x8000,'separate functional method stack; pending H11 init stack retained')
        for row in fields:
            a=row['address'];value=row['value']
            if a in state.memory:assert number(state,a)==value
            else:ctor.put(state,a,8,value)
        literal=B+0x70a3687
        state.memory.update((literal+j,image.raw_byte(literal+j)) for j in range(6))
        typed_views(kernel,artifacts,output,state,base,session)
        save(prepared,state,base,producer_rows=session.rows,services=session.services,
            source_checkpoint=str(previous),native_flags_Frame_retained=old['frame'])
    session.readonly={B+0x70a3680+j:image.raw_byte(B+0x70a3680+j) for j in range(0x80)}
    session.readonly.update((B+0x7fc6800+j,image.raw_byte(B+0x7fc6800+j)) for j in range(0x30))
    initial_driver_vptr=number(session.state,ctor.OBJECT)
    result=session.drive('real H11 init continuation',base)
    assert result['stop']==dict(kind='returned',pc=RETURN) and result['frame']['x'][0]==1,result['stop']
    state=session.state
    assert number(state,ctor.OBJECT)==initial_driver_vptr
    assert number(state,ctor.OBJECT+0x10)==REGEXP and number(state,REGEXP)==LOCK
    assert number(state,ctor.OBJECT+0x20)==PROPERTY and number(state,ctor.OBJECT+0x18)==REGISTRY
    assert number(state,ctor.OBJECT+0x28)==SERVICEEXP
    assert number(state,PROPERTY+0x14,4)==number(state,REGISTRY+0x14,4)==0
    assert number(state,PROPERTY+0x18,4)==number(state,REGISTRY+0x18,4)==4
    assert number(state,PROPERTY+0x1c,4)==number(state,REGISTRY+0x1c,4)==4
    assert number(state,LOCK+0x18)==0 and number(state,LOCK+0x20,4)==0
    save(output/'completed-init.json.gz',state,result['frame'],services=session.services,
        source_checkpoint=str(previous),native_runtime_complete=False,
        field_producers='original stores only; fresh allocations and finite detached services explicitly recorded')
    report=dict(status='PASS_COMPLETE_H11_INIT_FUNCTIONAL_SERVICES',new_original_instructions=sum(r['instructions'] for r in session.rows),
        phases=session.rows,driver=hex(ctor.OBJECT),driver_vptr_unchanged=hex(initial_driver_vptr),
        registry_expansion=hex(REGEXP),recursive_lock=hex(LOCK),property_dictionary=hex(PROPERTY),
        registry_dictionary=hex(REGISTRY),service_expansion=hex(SERVICEEXP),
        complete_H11_init_return=1,real_typed_parser_produced_flags=True,real_lock_group_CASA_CASL=True,
        native_zone_allocator_and_registry_locks='strict Frames retained; detached service ABI branch only',
        next='actual attachment/provider state and live stack guard before complete native start/initializer/config',
        old_checks_reexecuted=0)
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    (output/'services.json').write_text(json.dumps(session.services,indent=2)+'\n')
    print(json.dumps({k:v for k,v in report.items() if k!='phases'},indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('kernel','artifacts','q','output'):p.add_argument('--'+key,type=Path,required=True)
    run(**vars(p.parse_args()))
