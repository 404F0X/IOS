"""Publish a same-Bus AP boot thread, then resume the retained live start Frame."""
import argparse,copy,gzip,json,types
from pathlib import Path
import driver_config_boot as boot

dt,registry,ctor,s,B=boot.dt,boot.registry,boot.ctor,boot.s,boot.B
CPU=B+0xab4c630
THREAD=B+0xac15d88
TEMPLATE=B+0x79d3488
LAB='same H11 Bus AP boot-thread publisher component and original native registry lock/start continuation'


def save(path,state,frame,**extra):
    with gzip.open(path,'wt') as stream:json.dump(dict(LAB=LAB,frame=frame,memory=s.blocks(state.memory),trace=state.trace,
        written_ranges=state.snapshot_written(),keys={k:list(map(hex,v)) for k,v in dt.start.init.KEYS.items()},**extra),stream,separators=(',',':'))


def load(path):return types.FunctionType(registry.load.__code__,dict(registry.load.__globals__,LAB=LAB))(path)


def restore(path):
    saved,state,frame=load(path)
    _,_,_,code=boot.restore(path.parent.parent/'ane-driver-config-boot/current.json.gz')
    source=json.loads((path.parent/'source.json').read_text())
    code.update((r['pc'],bytes.fromhex(r['bytes'])) for r in source['new_words'])
    # Native symbol/allocator probes remain evidence for the inherited finite
    # methods. Registry rwlocks are deliberately bound as real consumers here.
    for lo,hi in [(0x8026c54,0x8026e40),(0x85c0828,0x85c0d00)]:
        for pc in range(B+lo,B+hi,4):code.pop(pc,None)
    return saved,state,frame,code


class ThreadView:
    """Reuse the existing registry driver with this published thread value."""
    def __init__(self,session):self.session=session
    def __getattr__(self,name):
        if name=='THREAD':
            assert self.session.arch.get('tpidr_el1')==THREAD
            return THREAD
        return getattr(registry,name)


class Session(boot.Session):
    _call=types.FunctionType(dt.start.Session.call.__code__,dict(dt.start.Session.call.__globals__,save=save,load=load),argdefs=dt.start.Session.call.__defaults__)
    def __init__(self,context,output):
        resumed=context.pop('own_resumed',False)
        context['resumed']=False
        super().__init__(context,output)
        self.parent=dict(checkpoint='ane-driver-config-boot/current.json.gz',original_live_frame=context['consumer'],
            independently_completed_config_retained=True,driver=ctor.OBJECT,provider=dt.start.PROVIDER)
        self.arch={};self.publications=[];self.inputs=[];self.next_address=0x1620000
        if 0x1600000 not in self.state.memory:self.grant(0x1600000,0x10000,'new AP context helper stack; original live start/config stack retained')
        self.constructor_scope.update(services=self.services,fresh=lambda pc,regs=None,sp=None:self.fresh(pc,regs,sp=0x160bf00))
        self.lower_drive=types.MethodType(types.FunctionType(dt.Session.drive.__code__,dict(dt.Session.drive.__globals__,registry=ThreadView(self)),
            argdefs=dt.Session.drive.__defaults__,closure=dt.Session.drive.__closure__),self)
        if resumed:
            old=context['parent'];self.parent=old['parent'];self.arch=old['arch'];self.publications=old['publications'];self.inputs=old['inputs']
            self.services=old['services'];self.pool=old['pool'];self.allocations=old['allocations'];self.metadata=old['metadata']
            self.constructor_scope['services']=self.services
            self.next_address=max([0x1620000]+[r['address']+((r['size']+0xfff)&~0xfff) for r in self.allocations])
            self.rows=json.loads((output/'checks.json').read_text())['phases'];self.index=len(self.rows)
            self.static=context['previous_source'].get('static',[])
    def fresh(self,pc,regs=None,sp=0x160ef00):return registry.fresh(self.base,B+pc,regs,sp)
    def drive(self,label,frame,boundary=ctor.RETURN):
        for index in range(100):
            r=self.lower_drive(label+' context '+str(index),frame,boundary);stop=r['stop']
            if stop['kind']=='instruction_budget':frame=r['frame'];continue
            if stop['kind']=='unicorn_error' and stop['pc']==B+0xa169008 and 'FETCH_UNMAPPED' in stop.get('error',''):
                # The real BL target is present in IOSurface __TEXT_EXEC but
                # this fileset has no LC_FUNCTION_STARTS covering it. Its
                # PACIBSP entry, all branches, RETAB and following PACIBSP
                # delimit this complete concrete factory without a code stub.
                self.context['bind'](B+0xa169008,B+0xa16909c)
                frame=r['frame'];continue
            if stop['kind']=='system_register' and 'tpidr_el1' in stop['operand']:
                if 'tpidr_el1' not in self.arch:return r
                reg=int(stop['operand'].split(',')[0][1:]);value=self.arch['tpidr_el1']
                self.services.append(dict(service='software AP system-register read of actual current-thread MSR publication',
                    pc=stop['pc'],register='tpidr_el1',value=value,publisher=B+0x7fc5a44))
                frame=registry.stepped(r,stop['pc']+4,{reg:value});continue
            if stop['kind']=='memory' and stop['pc']==B+0x85bfa80 and stop['address']==B+0xabf7880:
                # Publishing TPIDR lets the old native pool-retire probe reach
                # its next actual input: the pool lock, before any lock call.
                # Preserve it, then reuse the already established finite local
                # intern removal contract, including its real flag writer.
                save(self.output/'native-pool-retire-lock-missing.json.gz',self.state,r['frame'],result=r,
                    arch=self.arch,publications=self.publications,parent=self.parent)
                address=r['frame']['x'][21]
                text=next(text for text,obj in self.pool.items() if obj==address)
                before=registry.number(self.state,address+12,4)
                cleared=self.component_call('same finite pool removal actual hashed-bit writer with real AP thread',
                    registry.stepped(r,B+0x85bfa8c),boundary=B+0x85bfa98)
                assert cleared['stop']==dict(kind='returned',pc=B+0x85bfa98)
                assert registry.number(self.state,address+12,4)==before&~2
                del self.pool[text]
                self.services.append(dict(service='existing finite local pool removal after true missing native pool mutex',
                    native_stop=stop,symbol=address,text=text,flags_before=before,flags_after=before&~2,
                    target_flag_writer=B+0x85bfa94))
                frame=registry.stepped(cleared,B+0x85bfbf4);continue
            if stop['kind']=='memory' and stop['pc']==B+0x8601324 and stop['address']==B+0xaba23d0:
                save(self.output/'native-IODeviceMemory-key-missing.json.gz',self.state,r['frame'],result=r,parent=self.parent,arch=self.arch)
                # IOService::initialize's actual independent key publisher.
                # The provider's resource array is still produced by its real
                # lifecycle; publishing this symbol supplies no MMIO object.
                self.context['bind'](B+0x861a574,B+0x861a588)
                made=self.drive('actual IOService initialize IODeviceMemory symbol publisher component',
                    self.fresh(0x861a574,sp=0x1608f00),boundary=B+0x861a588)
                assert made['stop']==dict(kind='returned',pc=B+0x861a588),made['stop']
                self.services.append(dict(service='actual IODeviceMemory key publisher component; provider resource array not supplied',
                    writer=B+0x861a584,global_address=B+0xaba23d0,value=registry.number(self.state,B+0xaba23d0)))
                frame=r['frame'];continue
            return r
        raise RuntimeError('new AP thread context loop')
    def image_input(self,address,width,role):
        assert all(address+j not in self.state.memory for j in range(width)),(hex(address),width)
        value=bytes(self.context['image'].raw_byte(address+j) for j in range(width))
        assert not any(address<=field<address+width for field in self.context['fixups'])
        self.state.memory.update((address+j,b) for j,b in enumerate(value))
        self.inputs.append(dict(address=address,width=width,bytes=value.hex(),role=role))


def build(kernel,q,output,resume=False):
    context=boot.build(kernel,q,q/'ane-driver-config-boot',True)
    if resume:
        old,state,frame,code=restore(output/'current.json.gz')
        previous=json.loads((output/'source.json').read_text());context.update(parent=old,state=state,consumer=frame,code=code,previous_source=previous,own_resumed=True)
        # boot.build's binding closure must continue writing this very code map.
        original_code=context['bind'].__closure__
        captured={name:cell for name,cell in zip(context['bind'].__code__.co_freevars,original_code)}
        captured['code'].cell_contents=code
    else:
        with gzip.open(q/'ane-driver-config-boot/original-config-after-boot-input.json.gz','rt') as stream:old_live=json.load(stream)
        assert old_live['LAB']==boot.LAB and old_live['frame']['pc']==B+0x802dc28
        context['consumer']=old_live['frame'];context['own_resumed']=False
    context['resumed']=False
    context['words'].clear();context['functions'].clear()
    if resume:
        context['words'].update((r['pc'],r) for r in previous['new_words']);context['functions'].extend(previous['functions'])
    for lo,hi in [(0x802dc10,0x802dd54),(0x802e72c,0x802e8ac)]:context['bind'](B+lo,B+hi)
    return context


def publish_thread(session):
    context=session.context;fx=context['fixups'][B+0xab2c7f0]
    assert fx['auth']==0 and fx['target']==B+0xabc8240
    for address,width,role in [(CPU,0x430,'fresh BootCpuData target static storage in CPU0 cold component'),
        (THREAD,0x578,'fresh target boot thread destination storage'),(TEMPLATE,0x578,'actual target thread template'),
        (fx['target'],8,'target boot-thread global publisher output storage'),
        (B+0x7a78db8,4,'explicit CPU0 cold master_cpu image input'),(B+0x700e7f0,16,'cpu_data_init immutable constant')]:
        session.image_input(address,width,role)
    session.input(B+0xab2c7f0,8,fx['target'],'actual nonauthenticated loader fixup for boot-thread publication destination')
    context['bind'](B+0x814f730,B+0x814f818)
    context['bind'](B+0x814f998,B+0x814f9a4)
    context['bind'](B+0x814f9fc,B+0x814fa50)
    context['bind'](B+0x7fc5a44,B+0x7fc5a64)
    made=session.drive('reused original inline cpu_data_init component',session.fresh(0x814f730),boundary=B+0x814f818)
    assert made['stop']==dict(kind='returned',pc=B+0x814f818),made['stop']
    cpu_number=registry.number(session.state,B+0x7a78db8,4);assert cpu_number==0
    made=session.drive('original CPU address and CPU0 number publisher',session.fresh(0x814f998,{8:cpu_number}),boundary=B+0x814f9a4)
    assert made['stop']==dict(kind='returned',pc=B+0x814f9a4) and made['frame']['x'][23]==CPU,made['stop']
    made=session.drive('original thread template copy and publication to current-thread entry',
        session.fresh(0x814f9fc,{23:CPU}),boundary=B+0x7fc5a44)
    assert made['stop']==dict(kind='returned',pc=B+0x7fc5a44) and made['frame']['x'][0]==THREAD,made['stop']
    save(session.output/'thread-before-MSR.json.gz',session.state,made['frame'],pending_original_frame=context['consumer'],inputs=session.inputs)
    value=made['frame']['x'][0]
    msr=session.drive('actual MSR TPIDR_EL1 current-thread publisher',made['frame'],boundary=B+0x7fc5a48)
    assert msr['stop']==dict(kind='returned',pc=B+0x7fc5a48),msr['stop']
    session.arch['tpidr_el1']=value
    session.publications.append(dict(pc=B+0x7fc5a44,word='80d018d5',register='tpidr_el1',value=value,mode='software system-register ABI after original MSR execution in Unicorn'))
    done=session.drive('complete original machine_set_current_thread and boot preemption publisher',msr['frame'],boundary=B+0x814fa50)
    assert done['stop']==dict(kind='returned',pc=B+0x814fa50),done['stop']
    assert registry.number(session.state,CPU+0x28)==THREAD and registry.number(session.state,THREAD+0x1a0)==CPU
    assert registry.number(session.state,THREAD+0x1a8,4)==0 and registry.number(session.state,THREAD+0x4a0,4)==0xfffff
    save(session.output/'AP-context-published.json.gz',session.state,done['frame'],pending_original_frame=context['consumer'],
        arch=session.arch,publications=session.publications,inputs=session.inputs)


def run(kernel,q,output,resume=False):
    assert (output/'experiment.json').exists()
    context=build(kernel,q,output,resume);session=Session(context,output)
    boot.attach_services(session)
    if not resume:
        strict=session.call('original live start config native TPIDR boundary retained',context['consumer'])
        assert strict['stop']==dict(kind='system_register',pc=B+0x802dc28,operand='x20, tpidr_el1')
        save(output/'native-start-TPIDR-missing.json.gz',session.state,strict['frame'],parent=session.parent,native_runtime_complete=False)
        publish_thread(session)
    r=session.drive('resume original live start config with actual published AP context',context['consumer'])
    save(output/'current.json.gz',session.state,r['frame'],parent=session.parent,arch=session.arch,publications=session.publications,inputs=session.inputs,
        services=session.services,pool=session.pool,allocations=session.allocations,metadata=session.metadata,result={k:v for k,v in r.items() if k!='memory'})
    source=dict(kernel=str(kernel),parent='ane-driver-config-boot/current.json.gz',new_words=list(context['words'].values()),functions=context['functions'],static=session.static,
        reused_producer_code='initializer_registry_thread.py/xnu_bootstrap target CPU0 boot-thread components, original target words rebound on this Bus',
        architecture_ABI='software AP register state published by actual MSR; no scheduler/world/real CPU transition',
        config_completed_independent_method_checkpoint='../ane-driver-config-boot/current.json.gz')
    (output/'source.json').write_text(json.dumps(source,indent=2)+'\n')
    (output/'target.asm').write_text('\n'.join(hex(r['pc'])+' '+r['bytes']+' '+r['op']+' '+r['operands'] for r in context['words'].values())+'\n')
    checks=dict(status='NEW_BOUNDARY',instructions=sum(row['instructions'] for row in session.rows),phases=session.rows,stop=r['stop'],old_inputs_reexecuted=0,
        original_start_returned=r['stop']==dict(kind='returned',pc=ctor.RETURN),arch=session.arch)
    (output/'checks.json').write_text(json.dumps(checks,indent=2)+'\n');print(json.dumps(checks|dict(phases=len(session.rows)),indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('kernel','q','output'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--resume',action='store_true');args=p.parse_args();args.output.mkdir(parents=True,exist_ok=True);run(**vars(args))
