"""Finish the original resource-failure start, then publish fresh ANE resources."""
import argparse,ast,copy,gzip,json,types,sys
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
import driver_start_context as prior

boot,dt,registry,ctor,s,B=prior.boot,prior.dt,prior.registry,prior.ctor,prior.s,prior.B
LAB='same H11 Bus original start failure completion and new archived-DT resource producer inputs'
METAS=[B+0xadf6000+off for off in (0x390,0x3b8,0x3e0,0x408,0x430)]


def save(path,state,frame,**extra):
    with gzip.open(path,'wt') as stream:json.dump(dict(LAB=LAB,frame=frame,memory=s.blocks(state.memory),trace=state.trace,
        written_ranges=state.snapshot_written(),keys={k:list(map(hex,v)) for k,v in dt.start.init.KEYS.items()},**extra),stream,separators=(',',':'))


def load(path):return types.FunctionType(registry.load.__code__,dict(registry.load.__globals__,LAB=LAB))(path)


def restore(path):
    saved,state,frame=load(path)
    _,_,_,code=prior.restore(path.parent.parent/'ane-driver-start-context/current.json.gz')
    source=json.loads((path.parent/'source.json').read_text())
    code.update((r['pc'],bytes.fromhex(r['bytes'])) for r in source['new_words'])
    for lo,hi in [(0x8026c54,0x8026e40),(0x85c0828,0x85c0d00)]:
        for pc in range(B+lo,B+hi,4):code.pop(pc,None)
    return saved,state,frame,code


def adapted_method(function,callee,scope):
    node=ast.parse(__import__('inspect').getsource(function).lstrip()).body[0]
    class Replace(ast.NodeTransformer):
        def visit_Call(self,n):
            self.generic_visit(n)
            if isinstance(n.func,ast.Attribute) and isinstance(n.func.value,ast.Call) and isinstance(n.func.value.func,ast.Name) and n.func.value.func.id=='super' and n.func.attr=='drive':
                n.func=ast.Attribute(value=ast.Name(id='self',ctx=ast.Load()),attr=callee,ctx=ast.Load())
            return n
    node=Replace().visit(node);ns=dict(scope)
    exec(compile(ast.fix_missing_locations(ast.Module(body=[node],type_ignores=[])),str(function.__code__.co_filename)+':same-Bus-local-dispatch','exec'),ns)
    return ns[function.__name__]


class Session(prior.Session):
    _call=types.FunctionType(dt.start.Session.call.__code__,dict(dt.start.Session.call.__globals__,save=save,load=load),argdefs=dt.start.Session.call.__defaults__)
    def __init__(self,context,output):
        resumed=context.pop('resource_resumed',False);context['own_resumed']=False
        super().__init__(context,output)
        old=context['parent'];self.arch=old['arch'];self.publications=old['publications'];self.inputs=[]
        self.parent=dict(checkpoint='ane-driver-start-context/current.json.gz',original_start_failure_frame=context['consumer'],driver=ctor.OBJECT,provider=dt.start.PROVIDER)
        self.next_address=0x1820000;self.workflow={}
        if 0x1800000 not in self.state.memory:self.grant(0x1800000,0x10000,'new resource/metadata helper stacks; original start error Frame remains on its original stack')
        self.constructor_scope.update(services=self.services,fresh=lambda pc,regs=None,sp=None:self.fresh(pc,regs,sp=0x180bf00))
        self.registry_drive=self.lower_drive
        array=boot.collections.array
        self.array_drive=types.MethodType(adapted_method(array.Session.drive,'registry_drive',vars(array)),self)
        self.lower_drive=types.MethodType(adapted_method(boot.collections.Session.drive,'array_drive',vars(boot.collections)),self)
        self.context_drive=types.MethodType(prior.Session.drive,self)
        self.boot_drive=types.MethodType(adapted_method(boot.Session.drive,'context_drive',vars(boot)),self)
        if resumed:
            self.parent=old['parent'];self.inputs=old['inputs'];self.services=old['services'];self.pool=old['pool'];self.allocations=old['allocations'];self.metadata=old['metadata']
            self.constructor_scope['services']=self.services
            self.next_address=max([0x1820000]+[r['address']+((r['size']+0xfff)&~0xfff) for r in self.allocations])
            self.rows=json.loads((output/'checks.json').read_text())['phases'];self.index=len(self.rows)
            self.static=context['previous_source'].get('static',[])
            self.workflow=old.get('workflow',{})
    def fresh(self,pc,regs=None,sp=0x180ef00):return registry.fresh(self.base,B+pc,regs,sp)
    def materialize(self,address,width,pc):
        field=next((a for a in range(address-7,address+width) if a in self.context['fixups']),None)
        if field is not None and (B+0x7ea1700<=field<B+0x7ea2000 or B+0x7a9a900<=field<B+0x7a9b800 or field==B+0x7ad4978):
            f=self.context['fixups'][field];value=f['target']
            if f['auth']:
                assert (f['key'],f['addrdiv'])==(0,1)
                value=s.qarma.sign_canonical48(value,s.blend(field,f['diversity']),*dt.start.init.KEYS['IA'],algorithm='qarma5',version='base')
            encoded=value.to_bytes(8,'little')
            for j,b in enumerate(encoded):
                assert self.state.memory.get(field+j,b)==b
                self.state.memory[field+j]=b;self.readonly[field+j]=b
            self.static.append(dict(address=field,bytes=encoded.hex(),fixup=f));return True
        return super().materialize(address,width,pc)
    def bind_unindexed(self,entry):
        raw,sec=self.context['kc'].word(entry)
        if raw is None or sec['member']!='com.apple.iokit.IOSurface':return False
        cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);first=next(cs.disasm(raw,entry))
        if first.mnemonic not in ('pacibsp','bti'):return False
        terminal=False
        for pc in range(entry+4,min(entry+0x2000,sec['end']),4):
            word,_=self.context['kc'].word(pc);i=next(cs.disasm(word,pc))
            if terminal and i.mnemonic in ('pacibsp','bti'):
                self.context['bind'](entry,pc)
                self.services.append(dict(service='original IOSurface complete method binding without covering LC_FUNCTION_STARTS',entry=entry,end=pc,
                    boundary='original terminal plus next PACIBSP/BTI function entry'))
                return True
            if i.mnemonic in ('ret','retab','b'):terminal=True
        return False
    def parse_view(self,view):
        # Existing compiler-declaration parser and independent C interface,
        # with this component's own helper stack and exact new declaration.
        sys.path.insert(0,str(ctor.ROOT/'research/typed_heap'));import sep_views as typed
        raw=bytes(self.context['image'].raw_byte(view+0x28+j) for j in range(8))
        flags,size=int.from_bytes(raw[:4],'little'),int.from_bytes(raw[4:],'little')
        assert flags in (0x61,0x64) and 0<size<=0x10000,(hex(view),raw.hex())
        for j,b in enumerate(raw):
            assert view+0x28+j not in self.state.memory
            self.state.memory[view+0x28+j]=b
        count=self.allocate(8,'new compiler declaration parser count');ctor.put(self.state,count,8,0)
        reference=copy.deepcopy(self.state);args=[1,view,view+0x40,count,0,0]
        r=self.drive('new resource exact compiler declaration parser',self.fresh(0x872ee28,dict(enumerate(args)),sp=0x180af00))
        assert r['stop']==dict(kind='returned',pc=ctor.RETURN),r['stop']
        assert typed.readable(reference,1,args,self.output.parent/'ane-driver-registry/typed-views/sep_views.so')==dict(status=1,required=None)
        persistent=lambda st:{a:b for a,b in st.memory.items() if not 0x1800000<=a<0x1810000}
        assert persistent(reference)==persistent(self.state)
        self.services.append(dict(service='reused target declaration parser and C full persistent bytes equal for new resource input',view=view,raw=raw.hex()))
    def drive(self,label,frame,boundary=ctor.RETURN):
        for index in range(100):
            r=self.boot_drive(label+' resources '+str(index),frame,boundary);stop=r['stop']
            if stop['kind'] in ('unbound_code','unicorn_error') and self.bind_unindexed(stop['pc']):frame=r['frame'];continue
            if stop['kind']=='memory' and stop['pc']==B+0x8581254:
                self.parse_view(r['frame']['x'][0]);frame=r['frame'];continue
            if stop['kind']=='memory' and stop['address']==B+0x7a9a9a0:
                assert registry.number(self.state,B+0xab3f41a,1)==0x40
                assert bytes(self.context['image'].raw_byte(stop['address']+j) for j in range(8))==bytes(8)
                self.input(stop['address'],8,0,'cold IOGeneralMemoryDescriptor_zone image declaration under retained explicit kIOTracking skip-zone policy')
                frame=r['frame'];continue
            if stop['kind']=='memory' and stop['pc']==B+0x808c2ec and r['frame']['x'][21]==B+0x7aef231:
                save(self.output/'native-class-load-old-buffer-zone-introspection-missing.json.gz',self.state,r['frame'],result=r,parent=self.parent)
                self.services.append(dict(service='existing finite retired-container free return ABI after actual static class vector growth',
                    native_stop=stop,address=r['frame']['x'][20],size=r['frame']['x'][19],native_VM_reclamation='absent; retired bytes retained'))
                frame=registry.stepped(r,B+0x8027238);continue
            if stop['kind']=='memory' and stop['pc']==B+0x802760c and r['frame']['x'][0]==B+0x7ad6fa0:
                save(self.output/'native-listener-mutex-zone-missing.json.gz',self.state,r['frame'],result=r,parent=self.parent)
                address=self.allocate(16,'fresh lck_mtx_t zone-return ABI; actual IOLockAlloc initializes all 16 bytes and group accounting')
                self.services.append(dict(service='new exact-size mutex zone allocation return ABI',native_stop=stop,address=address,size=16))
                frame=registry.stepped(r,B+0x8027644,{0:address});continue
            if stop['kind']=='memory' and stop['pc']==B+0x802760c and r['frame']['x'][0]==B+0x7ad73e0:
                save(self.output/'native-listener-thread-call-zone-missing.json.gz',self.state,r['frame'],result=r,parent=self.parent)
                address=self.allocate(0x80,'fresh thread_call zone-return ABI; actual thread_call_allocate_with_priority initializes its fields')
                self.services.append(dict(service='new exact-size thread_call allocation return ABI',native_stop=stop,address=address,size=0x80))
                frame=registry.stepped(r,B+0x8027644,{0:address});continue
            return r
        raise RuntimeError('resource continuation loop')


def build(kernel,q,output,resume=False):
    context=prior.build(kernel,q,q/'ane-driver-start-context',True)
    previous={}
    if resume:
        old,state,frame,code=restore(output/'current.json.gz');previous=json.loads((output/'source.json').read_text())
        context.update(parent=old,state=state,consumer=frame,code=code)
        cells=dict(zip(context['bind'].__code__.co_freevars,context['bind'].__closure__));cells['code'].cell_contents=code
    context['resource_resumed']=resume;context['own_resumed']=False;context['previous_source']=previous
    context['words'].clear();context['functions'].clear()
    if resume:
        context['words'].update((r['pc'],r) for r in previous['new_words']);context['functions'].extend(previous['functions'])
    return context


def persist(session,result,stage,**extra):
    c=session.context;o=session.output
    save(o/'current.json.gz',session.state,result['frame'],parent=session.parent,arch=session.arch,publications=session.publications,inputs=session.inputs,
        services=session.services,pool=session.pool,allocations=session.allocations,metadata=session.metadata,stage=stage,
        result={k:v for k,v in result.items() if k!='memory'},workflow=session.workflow,**extra)
    (o/'source.json').write_text(json.dumps(dict(kernel=c['kc'].path,parent='ane-driver-start-context/current.json.gz',
        new_words=list(c['words'].values()),functions=c['functions'],static=session.static),indent=2)+'\n')
    (o/'target.asm').write_text('\n'.join(hex(r['pc'])+' '+r['bytes']+' '+r['op']+' '+r['operands'] for r in c['words'].values())+'\n')
    report=dict(status='NEW_BOUNDARY',stage=stage,instructions=sum(r['instructions'] for r in session.rows),phases=session.rows,stop=result['stop'],old_inputs_reexecuted=0,**extra)
    (o/'checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report|dict(phases=len(session.rows)),indent=2))


def run(kernel,q,output,resume=False):
    assert (output/'experiment.json').exists()
    context=build(kernel,q,output,resume);session=Session(context,output);boot.attach_services(session)
    stage=context['parent'].get('stage','metadata') if resume else 'metadata'
    if not resume:
        save(output/'original-failure-IOSurface-metadata-missing.json.gz',session.state,context['consumer'],parent=session.parent)
        for address in METAS:session.grant(address,40,'fresh target IOSurface shared-event static declaration before first instances')
        context['bind'](B+0xa16ba84,B+0xa16bbc4)
        r=session.drive('complete original IOSurface shared-event static constructor batch',session.fresh(0xa16ba84))
    elif stage=='original_start_returned':r=context['parent']['result']
    else:r=session.drive('continue same-Bus resource lifecycle '+stage,context['consumer'])
    if stage=='metadata' and r['stop']==dict(kind='returned',pc=ctor.RETURN):
        save(output/'IOSurface-static-metadata-constructed.json.gz',session.state,r['frame'],metadata_addresses=METAS,parent=session.parent)
        stage='original_start'
        r=session.drive('continue original start error path after real metadata publication',session.parent['original_start_failure_frame'])
    if stage=='original_start' and r['stop']==dict(kind='returned',pc=ctor.RETURN):
        save(output/'original-start-returned.json.gz',session.state,r['frame'],result=r,parent=session.parent,return_value=r['frame']['x'][0])
        stage='original_start_returned'
    if stage=='original_start_returned':
        session.workflow['old_start_return']=r['frame']['x'][0]
        sys.path.insert(0,str(ctor.ROOT/'research/avd'));import device_memory_producer as d
        def replace(v):
            if isinstance(v,types.CodeType):return v.replace(co_consts=tuple(map(replace,v.co_consts)))
            if isinstance(v,tuple):return tuple(map(replace,v))
            return '/device-tree/arm-io/ane' if v=='/device-tree/arm-io/avd' else v
        parser=types.FunctionType(replace(d.dt_resources.__code__),d.dt_resources.__globals__)
        archive=parser(ctor.ROOT.parent/'recovered-artifacts/firmware/DeviceTree.j717ap.im4p.payload')
        (output/'archived-ANE-resources.json').write_text(json.dumps(archive,indent=2)+'\n')
        session.workflow.update(resources=archive['resources'],descriptors=[])
        for off in (0xaba2b80,0xaba2bd0,0xaba2ad0,0xaba2af8):
            session.grant(B+off,40,'fresh target IOMemoryDescriptor family static declaration before first physical resource object')
        stage='resource_metadata'
        context['bind'](B+0x86666d0,B+0x8666840)
        r=session.drive('complete original IOMemoryDescriptor family static constructors',session.fresh(0x86666d0))
    if stage=='resource_metadata' and r['stop']==dict(kind='returned',pc=ctor.RETURN):
        stage='descriptor'
        row=session.workflow['resources'][0]
        r=session.drive('full target ANE physical descriptor factory 0',session.fresh(0x866708c,{0:row['physical_address'],1:row['length'],2:0x800,3:0}))
    while stage=='descriptor' and r['stop']==dict(kind='returned',pc=ctor.RETURN):
        index=len(session.workflow['descriptors']);address=r['frame']['x'][0];assert address
        session.workflow['descriptors'].append(address)
        save(output/('physical-descriptor-%d.json.gz'%index),session.state,r['frame'],resource=session.workflow['resources'][index],descriptor=address,parent=session.parent)
        index+=1
        if index==len(session.workflow['resources']):
            stage='resource_array'
            r=session.drive('complete OSArray withCapacity for all archived ANE reg resources',session.fresh(0x8583200,{0:index}))
        else:
            row=session.workflow['resources'][index]
            r=session.drive('full target ANE physical descriptor factory '+str(index),session.fresh(0x866708c,{0:row['physical_address'],1:row['length'],2:0x800,3:0}))
    if stage=='resource_array' and r['stop']==dict(kind='returned',pc=ctor.RETURN):
        session.workflow.update(array=r['frame']['x'][0],appended=0)
        assert session.workflow['array']
        stage='append'
        r=session.drive('actual OSArray append ANE resource 0',session.fresh(0x8581bb0,{0:session.workflow['array'],1:session.workflow['descriptors'][0]}))
    while stage=='append' and r['stop']==dict(kind='returned',pc=ctor.RETURN):
        assert r['frame']['x'][0]==1
        session.workflow['appended']+=1;index=session.workflow['appended']
        if index==len(session.workflow['descriptors']):
            stage='publish'
            session.workflow['key']=registry.number(session.state,B+0xaba23d0)
            save(output/'before-IODeviceMemory-publication.json.gz',session.state,r['frame'],workflow=session.workflow,parent=session.parent)
            r=session.drive('real provider registry setProperty IODeviceMemory full method',session.fresh(0x85fb120,
                {0:dt.start.PROVIDER,1:session.workflow['key'],2:session.workflow['array']}))
        else:r=session.drive('actual OSArray append ANE resource '+str(index),session.fresh(0x8581bb0,{0:session.workflow['array'],1:session.workflow['descriptors'][index]}))
    if stage=='publish' and r['stop']==dict(kind='returned',pc=ctor.RETURN):
        assert r['frame']['x'][0]==1
        save(output/'provider-IODeviceMemory-published.json.gz',session.state,r['frame'],workflow=session.workflow,parent=session.parent)
        stage='get_memory'
        r=session.drive('actual provider getDeviceMemoryWithIndex 0 after property publication',session.fresh(0x860130c,{0:dt.start.PROVIDER,1:0}))
    if stage=='get_memory' and r['stop']==dict(kind='returned',pc=ctor.RETURN):
        assert r['frame']['x'][0]==session.workflow['descriptors'][0]
        session.workflow['get_memory_return']=r['frame']['x'][0]
        session.grant(0x1a00000,0x10000,'new complete start call stack after explicit changed provider resource input; original failed start stack retained')
        stage='new_start'
        incoming=session.fresh(0x8eb30a4,{0:ctor.OBJECT,1:dt.start.PROVIDER},sp=0x1a0ef00)
        save(output/'before-new-full-start.json.gz',session.state,incoming,workflow=session.workflow,parent=session.parent,
            component_ABI='separate complete start call after six archived DT physical resources are actually published on same provider')
        r=session.drive('new complete H11 start after same-Bus physical resource publication',incoming)
    if stage=='new_start' and r['stop']==dict(kind='returned',pc=ctor.RETURN):
        session.workflow['new_start_return']=r['frame']['x'][0];stage='new_start_returned'
    persist(session,r,stage)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('kernel','q','output'):p.add_argument('--'+key,type=Path,required=True)
    p.add_argument('--resume',action='store_true');args=p.parse_args();args.output.mkdir(parents=True,exist_ok=True);run(**vars(args))
