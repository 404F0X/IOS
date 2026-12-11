"""Complete the retained H11 initializer's fresh collection allocation batch."""
import argparse,copy,gzip,json,sys,types
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
import driver_array as array

dt,registry,ctor,s,B=array.dt,array.registry,array.ctor,array.s,array.B
LAB='retained H11 Bus collection metadata constructors and full initializer successor batch'
CLASSES={B+0xaba1918:dict(name='OSSet',entry=B+0x85bdc08,size=32,literal=B+0x70a1b52,meta_vtable=B+0x7a92880),
         B+0xaba18a0:dict(name='OSOrderedSet',entry=B+0x85b950c,size=72,literal=B+0x70a1982,meta_vtable=B+0x7a923b0)}
BOUNDARY=B+0x8eb316c


def save(path,state,frame,**extra):
    with gzip.open(path,'wt') as stream:json.dump(dict(LAB=LAB,frame=frame,memory=s.blocks(state.memory),trace=state.trace,
        written_ranges=state.snapshot_written(),keys={k:list(map(hex,v)) for k,v in dt.start.init.KEYS.items()},**extra),stream,separators=(',',':'))


def load(path):return types.FunctionType(registry.load.__code__,dict(registry.load.__globals__,LAB=LAB))(path)


def restore(path):
    saved,state,frame=load(path)
    _,_,_,code=array.restore(path.parent.parent/'ane-driver-array/current.json.gz')
    code.update((row['pc'],bytes.fromhex(row['bytes'])) for row in json.loads((path.parent/'source.json').read_text())['new_words'])
    return saved,state,frame,code


class Session(array.Session):
    _call=types.FunctionType(dt.start.Session.call.__code__,dict(dt.start.Session.call.__globals__,save=save,load=load),argdefs=dt.start.Session.call.__defaults__)
    def __init__(self,context,output):
        parent=dict(checkpoint='ane-driver-array/current.json.gz',consumer_frame=context['consumer'],driver=ctor.OBJECT)
        dt.start.Session.__init__(self,context['state'],context['consumer'],context['code'],output,parent)
        self.context=context;self.next_address=0xc80000;self.allocations=[];self.static=[];self.probing=False;self.metadata=[]
        self.grant(0xf00000,0x10000,'new batch constructor/helper stacks; every parent Frame stack retained')
    def fresh(self,pc,regs=None,sp=0xf07f00):return registry.fresh(self.base,B+pc,regs,sp)
    def materialize(self,address,width,pc):
        field=next((a for a in range(address-7,address+width) if a in self.context['fixups']),None)
        if field is not None and B+0x7a92000<=field<B+0x7a92a00:
            f=self.context['fixups'][field];assert (f['auth'],f['key'],f['addrdiv'])==(1,0,1)
            data=s.qarma.sign_canonical48(f['target'],s.blend(field,f['diversity']),*dt.start.init.KEYS['IA'],algorithm='qarma5',version='base').to_bytes(8,'little')
            for j,byte in enumerate(data):
                assert self.state.memory.get(field+j,byte)==byte
                self.state.memory[field+j]=byte;self.readonly[field+j]=byte
            self.static.append(dict(address=hex(field),data_hex=data.hex(),fixup=f));return True
        return super().materialize(address,width,pc)
    def parse_view(self,view):
        sys.path.insert(0,str(ctor.ROOT/'research/typed_heap'));import sep_views as typed
        raw=bytes(self.context['image'].raw_byte(view+0x28+j) for j in range(8))
        flags,size=int.from_bytes(raw[:4],'little'),int.from_bytes(raw[4:],'little')
        assert flags in (0x61,0x64) and 0<size<=0x10000,(hex(view),raw.hex())
        for j,byte in enumerate(raw):
            assert view+0x28+j not in self.state.memory
            self.state.memory[view+0x28+j]=byte
        count=self.allocate(8,'new batch compiler declaration parser count');ctor.put(self.state,count,8,0)
        reference=copy.deepcopy(self.state);args=[1,view,view+0x40,count,0,0]
        r=self.drive('new batch original compiler declaration parser',self.fresh(0x872ee28,dict(enumerate(args)),sp=0xf0bf00))
        assert r['stop']==dict(kind='returned',pc=ctor.RETURN),r['stop']
        assert typed.readable(reference,1,args,self.output.parent/'ane-driver-registry/typed-views/sep_views.so')==dict(status=1,required=None)
        persistent=lambda st:{a:b for a,b in st.memory.items() if not 0xf00000<=a<0xf10000}
        assert persistent(reference)==persistent(self.state)
        self.services.append(dict(service='new batch compiler declaration original parser and C full persistent RAM equal',view=hex(view),raw_fields=raw.hex()))
    def produce_metadata(self,address,pending):
        info=CLASSES[address];assert all(address+j not in self.state.memory for j in range(40))
        self.grant(address,40,'fresh '+info['name']+' static declaration storage before first new object')
        made=self.drive('full original '+info['name']+' static constructor',self.fresh(info['entry']-B))
        assert made['stop']==dict(kind='returned',pc=ctor.RETURN),made['stop']
        self.metadata.append(dict(address=address,**info))
        save(self.output/('metadata-'+info['name']+'.json.gz'),self.state,made['frame'],pending_consumer=pending,
            parent=self.parent,services=self.services,allocations=self.allocations)
    def drive(self,label,frame,boundary=ctor.RETURN):
        for index in range(100):
            r=super().drive(label+' batch '+str(index),frame,boundary);stop=r['stop'];pc=stop['pc']
            if stop['kind']=='memory' and stop['address'] in CLASSES:
                self.produce_metadata(stop['address'],r['frame']);frame=r['frame'];continue
            if stop['kind']=='memory' and stop['address']==B+0x7a92868:
                assert registry.number(self.state,B+0xab3f41a,1)==0x40
                raw=bytes(self.context['image'].raw_byte(stop['address']+j) for j in range(8));assert raw==bytes(8)
                self.input(stop['address'],8,0,'fresh OSSet_zone cold null declaration under retained explicit kIOTracking branch')
                frame=r['frame'];continue
            if stop['kind']=='memory' and pc==B+0x85b8fd8 and stop['address']==B+0x7ae4e8c:
                self.parse_view(B+0x7ae4e60);frame=r['frame'];continue
            if stop['kind']=='memory' and pc==B+0x85ecce0 and stop['address']==B+0x7c2cb58:
                self.parse_view(B+0x7c2cb30);frame=r['frame'];continue
            return r
        raise RuntimeError('new collection batch service budget')


def build(kernel,q,output):
    parent,state,consumer,code=array.restore(q/'ane-driver-array/current.json.gz')
    assert consumer['pc']==B+0x85be02c
    kc=ctor.KC(kernel);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    _,parsed,image,fixups=registry.image_binding(kernel);words={};functions=[]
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
    for info in CLASSES.values():bind(info['entry'])
    for pc in range(B+0x8026c54,B+0x8026e40,4):code.pop(pc,None)
    code.setdefault(B+0x8026000,b'')
    return dict(state=state,consumer=consumer,parent=parent,code=code,kc=kc,parsed=parsed,image=image,fixups=fixups,words=words,functions=functions,bind=bind)


def run(kernel,q,output):
    assert (output/'experiment.json').exists()
    context=build(kernel,q,output);session=Session(context,output)
    r=session.drive('original H11 initializer complete collection successor batch',context['consumer'],boundary=BOUNDARY)
    save(output/'current.json.gz',session.state,r['frame'],parent=session.parent,services=session.services,
        allocations=session.allocations,metadata=session.metadata,result={k:v for k,v in r.items() if k!='memory'})
    (output/'source.json').write_text(json.dumps(dict(kernel=str(kernel),parent='ane-driver-array/current.json.gz',new_words=list(context['words'].values()),
        functions=context['functions'],static=session.static,classes=[dict(address=a,**info,
            initializer_fixups=[hex(p) for p,f in context['fixups'].items() if f['target']==info['entry']]) for a,info in CLASSES.items()]),indent=2)+'\n')
    (output/'target.asm').write_text('\n'.join(hex(r['pc'])+' '+r['bytes']+' '+r['op']+' '+r['operands'] for r in context['words'].values())+'\n')
    complete=r['stop']==dict(kind='returned',pc=BOUNDARY)
    checks=dict(status='INITIALIZER_RETURNED' if complete else 'NEW_BOUNDARY',initializer_complete=complete,
        instructions=sum(p['instructions'] for p in session.rows),phases=session.rows,stop=r['stop'],old_inputs_reexecuted=0)
    (output/'checks.json').write_text(json.dumps(checks,indent=2)+'\n');print(json.dumps(checks|dict(phases=len(session.rows)),indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('kernel','q','output'):p.add_argument('--'+key,type=Path,required=True)
    args=p.parse_args();args.output.mkdir(parents=True,exist_ok=True);run(**vars(args))
