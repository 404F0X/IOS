"""Construct OSArray metadata and resume its real pending H11 caller Bus."""
import argparse,copy,ctypes as C,gzip,json,sys,types
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
import driver_device_tree as dt

registry,ctor,s,B=dt.registry,dt.ctor,dt.s,dt.B
META,NAME,SUPER=B+0xaba1680,B+0x709ccb3,B+0xaba1940
STALLED=B+0xabf75b0
LAB='same retained H11 Bus actual OSArray static constructor and withCapacity; explicit tracking/allocation services'


def save(path,state,frame,**extra):
    with gzip.open(path,'wt') as stream:json.dump(dict(LAB=LAB,frame=frame,memory=s.blocks(state.memory),
        trace=state.trace,written_ranges=state.snapshot_written(),keys={k:list(map(hex,v)) for k,v in dt.start.init.KEYS.items()},**extra),stream,separators=(',',':'))


def load(path):return types.FunctionType(registry.load.__code__,dict(registry.load.__globals__,LAB=LAB))(path)


def restore(path):
    saved,state,frame=load(path)
    _,_,_,code=dt.restore(path.parent.parent/'ane-driver-device-tree/current.json.gz')
    code.update((row['pc'],bytes.fromhex(row['bytes'])) for row in json.loads((path.parent/'source.json').read_text())['new_words'])
    return saved,state,frame,code


class Session(dt.Session):
    _call=types.FunctionType(dt.start.Session.call.__code__,dict(dt.start.Session.call.__globals__,save=save,load=load),argdefs=dt.start.Session.call.__defaults__)
    def __init__(self,context,output):
        parent=dict(checkpoint='ane-driver-device-tree/current.json.gz',consumer_frame=context['consumer'],driver=ctor.OBJECT)
        dt.start.Session.__init__(self,context['state'],context['consumer'],context['code'],output,parent)
        self.context=context;self.next_address=0xc40000;self.allocations=[];self.static=[]
        self.grant(0xe00000,0x10000,'fresh metadata/static initializer stacks, preserving every pending parent stack')
        self.probing=False
    def fresh(self,pc,regs=None,sp=0xe0ef00):return registry.fresh(self.base,B+pc,regs,sp)
    def call(self,label,frame,boundary=ctor.RETURN):
        r=self._call(label,frame,boundary)
        if r['stop']==dict(kind='unbound_code',pc=B+0x8026c54) and not self.probing:
            self.probing=True
            try:probe=self.native_probe('native array kalloc dependency',r['frame'])
            finally:self.probing=False
            self.services.append(dict(service='preserved real native kalloc Frame before exact-size fresh return ABI',native_stop=probe['stop']))
        return r
    def materialize(self,address,width,pc):
        field=next((a for a in range(address-7,address+width) if a in self.context['fixups']),None)
        if field==B+0x7a90dd0:
            f=self.context['fixups'][field];assert (f['auth'],f['key'],f['addrdiv'])==(1,0,1)
            value=s.qarma.sign_canonical48(f['target'],s.blend(field,f['diversity']),*dt.start.init.KEYS['IA'],algorithm='qarma5',version='base')
            data=value.to_bytes(8,'little')
            for j,byte in enumerate(data):
                assert self.state.memory.get(field+j,byte)==byte
                self.state.memory[field+j]=byte;self.readonly[field+j]=byte
            self.static.append(dict(address=hex(field),data_hex=data.hex(),fixup=f));return True
        return super().materialize(address,width,pc)
    def parse_view(self,view):
        # Same target parser and C reference as dt.Session; this new input is
        # the 24B OSMetaClass expansion declaration, not any accepted old view.
        sys.path.insert(0,str(ctor.ROOT/'research/typed_heap'));import sep_views as typed
        raw=bytes(self.context['image'].raw_byte(view+0x28+j) for j in range(8))
        assert raw==bytes.fromhex('6400000018000000'),raw.hex()
        for j,byte in enumerate(raw):
            assert view+0x28+j not in self.state.memory
            self.state.memory[view+0x28+j]=byte
        count=self.allocate(8,'new metadata expansion declaration parser count');ctor.put(self.state,count,8,0)
        reference=copy.deepcopy(self.state);args=[1,view,view+0x40,count,0,0]
        r=self.drive('new metadata expansion original declaration parser',self.fresh(0x872ee28,dict(enumerate(args)),sp=0xe0bf00))
        assert r['stop']==dict(kind='returned',pc=ctor.RETURN),r['stop']
        assert typed.readable(reference,1,args,self.output.parent/'ane-driver-registry/typed-views/sep_views.so')==dict(status=1,required=None)
        persistent=lambda st:{a:b for a,b in st.memory.items() if not 0xe00000<=a<0xe10000}
        assert persistent(reference)==persistent(self.state)
        self.services.append(dict(service='new metadata typed declaration parser and independent C full persistent RAM equal',view=hex(view)))
    def drive(self,label,frame,boundary=ctor.RETURN):
        for index in range(100):
            r=super().drive(label+' component '+str(index),frame,boundary);stop=r['stop'];pc=stop['pc']
            if stop['kind']=='write_storage' and stop['address']==STALLED:
                self.grant(STALLED,8,'actual preModLoad sStalled publisher destination');frame=r['frame'];continue
            if stop['kind']=='memory' and pc==B+0x857e6d0:
                self.services.append(dict(service='serialized class-load critical-section return ABI',native_stop=stop,resume=hex(B+0x857e6ec)))
                frame=registry.stepped(r,B+0x857e6ec);continue
            if stop['kind']=='memory' and pc==B+0x802760c and stop['address']==B+0x7ae4820:
                address=self.allocate(32,'fresh StalledData native-zone allocation-return ABI')
                frame=registry.stepped(r,B+0x8027644,{0:address});continue
            if stop['kind']=='memory' and pc==B+0x857d8bc and stop['address']==B+0x7ae47c8:
                self.parse_view(B+0x7ae47a0);frame=r['frame'];continue
            if stop['kind']=='memory' and pc==B+0x8582e9c:
                assert stop['address']==B+0xab3f41a
                self.input(stop['address'],1,0x40,'explicit functional kIOTracking-enabled gIOKitDebug+2 input; live policy remains unknown')
                frame=r['frame'];continue
            if stop['kind']=='memory' and pc==B+0x8582938:
                assert stop['address']==B+0x7a90d50
                raw=bytes(self.context['image'].raw_byte(stop['address']+j) for j in range(8));assert raw==bytes(8)
                self.input(stop['address'],8,0,'fresh class-zone cold null declaration, retained by actual kIOTracking skip-zone branch')
                frame=r['frame'];continue
            if stop['kind']=='memory' and stop['address']==SUPER+0x24 and pc==B+0x85829ac:
                self.input(SUPER+0x24,4,1,'existing detached superclass instance-count ABI, same contract as reused constructors')
                frame=r['frame'];continue
            return r
        raise RuntimeError('new array metadata service budget')


def build(kernel,q,output):
    parent,state,consumer,code=dt.restore(q/'ane-driver-device-tree/current.json.gz')
    assert consumer['pc']==B+0x858321c
    kc=ctor.KC(kernel);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    _,parsed,image,fixups=registry.image_binding(kernel);words={};functions=[]
    def bind(entry,end=None):
        if end is None:
            _,sec=kc.word(entry);fn=kc.function(entry,sec['member']);assert fn
            end=int(fn['end'],16)
        rows=[]
        for pc in range(entry,end,4):
            raw,sec=kc.word(pc);assert raw is not None
            i=next(cs.disasm(raw,pc));row=dict(pc=pc,bytes=raw.hex(),op=i.mnemonic,operands=i.op_str,member=sec['member'])
            words[pc]=row;code[pc]=raw;rows.append(row)
        functions.append(dict(entry=hex(entry),end=hex(end),words=rows))
    for entry in (0x8582e64,0x857d86c,0x857e6b4,0x80275fc,0x8582924,0x8583200):bind(B+entry)
    # The native allocator is probed separately, then its existing bounded
    # exact-size return ABI is used by the unchanged dt method driver.
    for pc in range(B+0x8026c54,B+0x8026e40,4):code.pop(pc,None)
    code.setdefault(B+0x8026000,b'')
    return dict(state=state,consumer=consumer,parent=parent,code=code,kc=kc,parsed=parsed,image=image,fixups=fixups,words=words,functions=functions,bind=bind)


def run(kernel,q,output):
    assert (output/'experiment.json').exists()
    context=build(kernel,q,output);session=Session(context,output)
    assert all(META+j not in session.state.memory for j in range(40))
    assert all(STALLED+j not in session.state.memory for j in range(8))
    session.grant(META,40,'fresh OSArray static metadata declaration storage, before first object constructor')
    pre=session.drive('actual preModLoad producer',session.fresh(0x857e6b4,{0:NAME},sp=0xe03f00))
    if pre['stop']==dict(kind='returned',pc=ctor.RETURN):
        save(output/'premodload.json.gz',session.state,pre['frame'],parent=session.parent,services=session.services,allocations=session.allocations)
        r=session.drive('full original OSArray static constructor',session.fresh(0x8582e64,sp=0xe07f00))
        if r['stop']==dict(kind='returned',pc=ctor.RETURN):
            save(output/'constructed-metadata.json.gz',session.state,r['frame'],parent=session.parent,services=session.services,allocations=session.allocations)
            r=session.drive('resume exact original OSArray withCapacity and H11 caller',context['consumer'])
    else:r=pre
    save(output/'current.json.gz',session.state,r['frame'],parent=session.parent,services=session.services,
        allocations=session.allocations,result={k:v for k,v in r.items() if k!='memory'})
    (output/'source.json').write_text(json.dumps(dict(kernel=str(kernel),parent='ane-driver-device-tree/current.json.gz',
        functions=context['functions'],new_words=list(context['words'].values()),static=session.static,
        static_constructor=B+0x8582e64,metadata_publisher=B+0x8582ee4,
        loader_initializer_candidates=[hex(a) for a,f in context['fixups'].items() if f['target']==B+0x8582e64]),indent=2)+'\n')
    (output/'target.asm').write_text('\n'.join(hex(r['pc'])+' '+r['bytes']+' '+r['op']+' '+r['operands'] for r in context['words'].values())+'\n')
    checks=dict(status='NEW_BOUNDARY',instructions=sum(row['instructions'] for row in session.rows),phases=session.rows,
        stop=r['stop'],old_checks_reexecuted=0)
    (output/'checks.json').write_text(json.dumps(checks,indent=2)+'\n');print(json.dumps(checks|dict(phases=len(session.rows)),indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('kernel','q','output'):p.add_argument('--'+key,type=Path,required=True)
    args=p.parse_args();args.output.mkdir(parents=True,exist_ok=True);run(**vars(args))
