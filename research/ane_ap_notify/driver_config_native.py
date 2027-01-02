"""Resume real H11 start/config on its constructed driver/provider Bus."""
import argparse,ast,gzip,json,types
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
import driver_collections as collections

array,dt,registry,ctor,s,B=collections.array,collections.dt,collections.registry,collections.ctor,collections.s,collections.B
matching=dt.matching
LAB='same fully initialized H11 lifecycle Bus original initializeANESoCConfig and start continuation'


def save(path,state,frame,**extra):
    with gzip.open(path,'wt') as stream:json.dump(dict(LAB=LAB,frame=frame,memory=s.blocks(state.memory),trace=state.trace,
        written_ranges=state.snapshot_written(),keys={k:list(map(hex,v)) for k,v in dt.start.init.KEYS.items()},**extra),stream,separators=(',',':'))


def load(path):return types.FunctionType(registry.load.__code__,dict(registry.load.__globals__,LAB=LAB))(path)


def restore(path):
    saved,state,frame=load(path)
    _,_,_,code=collections.restore(path.parent.parent/'ane-driver-collections/current.json.gz')
    code.update((row['pc'],bytes.fromhex(row['bytes'])) for row in json.loads((path.parent/'source.json').read_text())['new_words'])
    for lo,hi in [(0x8026c54,0x8026e40),(0x85c0828,0x85c0d00)]:
        for pc in range(B+lo,B+hi,4):code.pop(pc,None)
    for pc in (B+0x8026000,B+0x85c0000):code.setdefault(pc,b'')
    return saved,state,frame,code


class Session(collections.Session):
    _call=types.FunctionType(dt.start.Session.call.__code__,dict(dt.start.Session.call.__globals__,save=save,load=load),argdefs=dt.start.Session.call.__defaults__)
    def __init__(self,context,output):
        parent=dict(checkpoint='ane-driver-collections/current.json.gz',consumer_frame=context['consumer'],driver=ctor.OBJECT,
            provider=dt.start.PROVIDER,initializer_complete=True)
        dt.start.Session.__init__(self,context['state'],context['consumer'],context['code'],output,parent)
        self.context=context;self.next_address=0x1100000;self.allocations=[];self.static=[];self.probing=False;self.metadata=[]
        if 0x1000000 not in self.state.memory:self.grant(0x1000000,0x10000,'new config helper stacks; actual start/config caller stack retained')
        # Restore only the finite logical pool from this exact Bus's own
        # ancestor. Its target-created object bytes are already in current RAM.
        with gzip.open(output.parent/'ane-driver-device-tree/current.json.gz','rt') as stream:self.pool=json.load(stream)['pool']
        tree=ast.parse(Path(matching.__file__).read_text());factory=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='create_factory_component')
        construct=next(n for n in factory.body if isinstance(n,ast.FunctionDef) and n.name=='construct')
        self.constructor_scope=dict(vars(matching),s=self.state,call=self.component_call,
            fresh=lambda pc,regs=None,sp=None:self.fresh(pc,regs,sp=0x100bf00),services=self.services,RETURN=ctor.RETURN,step=registry.stepped)
        exec(compile(ast.fix_missing_locations(ast.Module(body=[construct],type_ignores=[])),str(matching.__file__)+':unchanged-pure-construct-helper','exec'),self.constructor_scope)
        if context.get('resumed'):
            old=context['parent'];self.services=old['services'];self.pool=old['pool'];self.allocations=old['allocations'];self.metadata=old['metadata']
            self.parent=old['parent'];self.constructor_scope['services']=self.services
            self.next_address=max([0x1100000]+[row['address']+((row['size']+0xfff)&~0xfff) for row in self.allocations])
            previous=json.loads((output/'checks.json').read_text());self.rows=previous['phases'];self.index=len(self.rows)
            self.static=context['previous_source']['static']
    def fresh(self,pc,regs=None,sp=0x100ef00):return registry.fresh(self.base,B+pc,regs,sp)
    def materialize(self,address,width,pc):
        field=next((a for a in range(address-7,address+width) if a in self.context['fixups']),None)
        if field is not None and any(lo<=field<hi for lo,hi in
                [(B+0x7b3ed90,B+0x7b3ed90+0x800),(B+0x7c26f60,B+0x7c26f60+0x800)]):
            f=self.context['fixups'][field];assert (f['auth'],f['key'],f['addrdiv'])==(1,0,1)
            data=s.qarma.sign_canonical48(f['target'],s.blend(field,f['diversity']),*dt.start.init.KEYS['IA'],algorithm='qarma5',version='base').to_bytes(8,'little')
            for j,byte in enumerate(data):
                assert self.state.memory.get(field+j,byte)==byte
                self.state.memory[field+j]=byte;self.readonly[field+j]=byte
            self.static.append(dict(address=hex(field),data_hex=data.hex(),fixup=f));return True
        return super().materialize(address,width,pc)


def build(kernel,q,output,resume=False):
    parent,state,consumer,code=(restore(output/'current.json.gz') if resume else collections.restore(q/'ane-driver-collections/current.json.gz'))
    if not resume:assert consumer['pc']==B+0x8eb316c
    kc=ctor.KC(kernel);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    _,parsed,image,fixups=registry.image_binding(kernel);previous_source=json.loads((output/'source.json').read_text()) if resume else {}
    words={r['pc']:r for r in previous_source.get('new_words',[])};functions=previous_source.get('functions',[])
    def bind(entry,end=None):
        if end is None:
            _,section=kc.word(entry);fn=kc.function(entry,section['member']);assert fn
            end=int(fn['end'],16)
        rows=[]
        for pc in range(entry,end,4):
            raw,section=kc.word(pc);assert raw is not None;i=next(cs.disasm(raw,pc))
            row=dict(pc=pc,bytes=raw.hex(),op=i.mnemonic,operands=i.op_str,member=section['member'])
            words[pc]=row;code[pc]=raw;rows.append(row)
        functions.append(dict(entry=hex(entry),end=hex(end),words=rows))
    for lo,hi in [(0x8026c54,0x8026e40),(0x85c0828,0x85c0d00)]:
        for pc in range(B+lo,B+hi,4):code.pop(pc,None)
    for pc in (B+0x8026000,B+0x85c0000):code.setdefault(pc,b'')
    return dict(state=state,consumer=consumer,parent=parent,code=code,kc=kc,parsed=parsed,image=image,fixups=fixups,words=words,functions=functions,bind=bind,resumed=resume,previous_source=previous_source)


def run(kernel,q,output,resume=False):
    assert (output/'experiment.json').exists()
    context=build(kernel,q,output,resume);session=Session(context,output)
    # Reuse the exact finite-intern wrapper from dt.run, executing only new
    # symbol inputs on this retained Bus. No saved factory result is restored.
    native={}
    for name,entry in [('find',B+0x85c0828),('insert',B+0x85c0bac)]:
        fn=context['kc'].function(entry,'com.apple.kernel');old=dict(context['code']);context['bind'](entry,int(fn['end'],16))
        native[name]={pc:word for pc,word in context['code'].items() if entry<=pc<int(fn['end'],16)}
        context['code'].clear();context['code'].update(old)
    tree=ast.parse(Path(dt.__file__).read_text());runner=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='run')
    wrapper=next(n for n in runner.body if isinstance(n,ast.FunctionDef) and n.name=='drive')
    scope=dict(vars(dt),session=session,find=native['find'],insert=native['insert'],outer_drive=session.drive)
    exec(compile(ast.fix_missing_locations(ast.Module(body=[wrapper],type_ignores=[])),str(dt.__file__)+':unchanged-finite-intern-wrapper','exec'),scope)
    intern_drive=scope['drive']
    def drive(label,frame,boundary=ctor.RETURN):
        for index in range(50):
            r=intern_drive(label+' intern '+str(index),frame,boundary);stop=r['stop'];pc=stop['pc']
            if stop['kind']=='system_register' and pc==B+0x85bfa74:
                # The actual native pool lock/SMR boundary is retained in r.
                # Our earlier finite pool insertion owns no native hash table.
                # Reuse its matching removal contract, with the target's real
                # hashed-bit clear and epilogue; never instantiate a fake pool.
                address=r['frame']['x'][21]
                text=next((text for text,obj in session.pool.items() if obj==address),None)
                assert text is not None,(hex(address),session.pool)
                before=registry.number(session.state,address+12,4)
                cleared=session.component_call('actual finite pool remove hashed-bit writer',registry.stepped(r,B+0x85bfa8c),boundary=B+0x85bfa98)
                assert cleared['stop']==dict(kind='returned',pc=B+0x85bfa98)
                assert registry.number(session.state,address+12,4)==before&~2
                del session.pool[text]
                session.services.append(dict(service='finite local pool removal; real target hashed-bit clear; native hash table and lock not supplied',
                    symbol=address,text=text,native_stop=stop,flags_before=before,flags_after=before&~2))
                frame=registry.stepped(cleared,B+0x85bfbf4);continue
            if stop['kind']=='memory' and pc==B+0x85bfa3c and stop['address']==B+0x7a92a78:
                # Real OSSymbol::free has removed its finite local pool entry.
                # Do not invent the native zone pointer. Execute its original
                # tail epilogue, then retain the allocator entry as the strict
                # native stop before the detached deallocation-return service.
                free=session.component_call('actual symbol free epilogue to native zone deallocator',registry.stepped(r,B+0x85bfa44),boundary=B+0x808d49c)
                assert free['stop']==dict(kind='returned',pc=B+0x808d49c)
                session.services.append(dict(service='detached finite symbol storage deallocation-return ABI; bytes retained as retired allocation',
                    symbol=free['frame']['x'][1],native_stop=stop,allocator_entry=hex(B+0x808d49c)))
                frame=registry.stepped(free);continue
            if stop['kind']=='system_register' and stop['operand']=='x4, cntvctss_el0':
                session.services.append(dict(service='existing explicit software log timestamp',pc=hex(pc),value=0x12345678))
                frame=registry.stepped(r,pc+4,{4:0x12345678});continue
            if stop['kind']=='memory' and pc==B+0x85cbe8c and stop['address']==B+0xab3e0d0:
                session.services.append(dict(service='existing detached logging sink method ABI after preserved native statistics input boundary',
                    native_stop=stop,epilogue=hex(B+0x85cc310),driver_memory_result=False))
                # Its original guard check, callee-saved restore and RETAB run.
                frame=registry.stepped(r,B+0x85cc310);continue
            return r
        raise RuntimeError('new finite config service budget')
    session.drive=drive
    r=session.drive('original complete config and start',context['consumer'])
    save(output/'current.json.gz',session.state,r['frame'],parent=session.parent,services=session.services,pool=session.pool,
        allocations=session.allocations,metadata=session.metadata,result={k:v for k,v in r.items() if k!='memory'})
    (output/'source.json').write_text(json.dumps(dict(kernel=str(kernel),parent='ane-driver-collections/current.json.gz',new_words=list(context['words'].values()),
        functions=context['functions'],static=session.static,reused_code_helpers=['matching_service.create_factory_component.construct','driver_device_tree.run.drive']),indent=2)+'\n')
    (output/'target.asm').write_text('\n'.join(hex(r['pc'])+' '+r['bytes']+' '+r['op']+' '+r['operands'] for r in context['words'].values())+'\n')
    boot_args=r['stop']==dict(kind='memory',pc=B+0x870135c,address=B+0x7ad5568,width=8,first_missing=B+0x7ad5568)
    checks=dict(status='CONFIG_NATIVE_BOOT_ARGS_BOUNDARY' if boot_args else 'NEW_BOUNDARY',
        instructions=sum(p['instructions'] for p in session.rows),phases=session.rows,stop=r['stop'],old_inputs_reexecuted=0,
        config_entered=True,config_returned=False,start_returned=False,driver=hex(ctor.OBJECT),provider=hex(dt.start.PROVIDER),
        registry_input='retained fresh provider property dictionary; no archived DT properties imported',
        next_input=dict(pointer_slot=hex(B+0x7ad5568),pointer_width=8,subsequent_address_offset=0x6c,
            parameter_literal_address=hex(r['frame']['x'][1]),parameter_bytes=bytes(context['image'].raw_byte(r['frame']['x'][1]+j) for j in range(8)).hex(),
            destination=hex(r['frame']['x'][2]),length=r['frame']['x'][3]) if boot_args else None)
    (output/'checks.json').write_text(json.dumps(checks,indent=2)+'\n');print(json.dumps(checks|dict(phases=len(session.rows)),indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('kernel','q','output'):p.add_argument('--'+key,type=Path,required=True)
    p.add_argument('--resume',action='store_true')
    args=p.parse_args();args.output.mkdir(parents=True,exist_ok=True);run(**vars(args))
