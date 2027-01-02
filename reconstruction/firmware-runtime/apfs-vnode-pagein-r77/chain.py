"""Same-engine actual registration -> EMPTY -> nonzero APFS -> pagein.

Caller ABI installations mark explicit internal-entry boundaries. No state
snapshot is ever copied back; missing resources produce a durable strict stop.
"""
import gzip,json,time
from registration import create,D,B
from check import assertions

def peek(e,a,n=8):
    assert not any(v in e.bus.uninitialized for v in range(a,a+n))
    data,k=e.bus.locate(a,n)
    return int.from_bytes(bytes(data[k:k+n]) if data is not None else e.bus.image.read(a,n),'little')

def execute(native):
    e,manifest=create(native,lifecycle=True)
    return continue_pipeline(e,manifest,native)

def continue_pipeline(e,manifest,native):
    """Consume a live owned engine (optionally after actual bridge init).

    The caller keeps that same engine; this API accepts no serialized final
    frame/memory checkpoint. Only a direct caller ABI is installed here.
    """
    stages=[];stop=None
    e.frame.pc=B+0x87303b4;e.frame.x[0]=B+0xac6d0f8;e.frame.x[30]=0x10000;e.frame.sp=0x110000
    def run(label,boundary):
        nonlocal stop
        start=len(e.bus.log)
        stop=e.run(boundary) if native else e.run({boundary})
        stages.append(dict(stage=label,stop=stop,pc=hex(e.frame.pc),frame=bytes(e.frame).hex(),events=[start,len(e.bus.log)]))
        return not stop and e.frame.pc==boundary
    def call(label,entry,args,spec=None):
        f=e.frame;f.pc=B+entry;f.x[30]=0x10000
        for i,v in args.items():f.x[i]=v
        stages.append(dict(caller=label,entry=hex(f.pc),args={str(i):hex(v) for i,v in args.items()},spec=spec))
        return run(label,0x10000)
    def output():
        bus=e.bus
        return dict(stages=stages,stop=stop,frame=bytes(e.frame).hex(),log=bus.log,logical=bus.logical,raw_access=bus.raw_access,overlay={hex(a):v for a,v in bus.image.overlay.items()},anonymous={hex(a):bytes(d).hex() for a,d in bus.regions.items()},uninitialized=sorted(bus.uninitialized),tokens=sorted(list(k)+[v] for k,v in e.arch.pac.tokens.items()),architecture=e.arch.registers,manifest=manifest)
    if not run('sysctl-startup',0x10000):return output()
    e.frame.pc=B+0x81983cc
    if not run('index',B+0x8198414):return output()
    e.frame.pc=B+0xa714c0c
    if not run('full-registration',B+0xa714c60):return output()
    stages[-1]['semantic']=assertions(e,False)
    handle=peek(e,B+0xae14cc8);mount=0x214000;f=e.frame
    assert handle==B+0xab30608 and peek(e,handle+0x1c,4)==0
    assert peek(e,B+0xab86a90)==0 and peek(e,handle+0x40,4)&0x2000
    # Fresh finite field-producer phase; no after-stop object/handle patch.
    f.x[19]=mount;f.x[21]=handle;f.pc=B+0x81a22a4
    stages.append(dict(caller='mount-constructor-field-entry',args={'x19':hex(mount),'x21':hex(handle)},source='mount-vfsconf-entry-association-20261205.md#4',unexecuted='whole mount constructor/root flag blocks'))
    begin=len(e.bus.log)
    if not run('mount-authenticated-field-producers',B+0x81a22d4):return output()
    assert f.x[8]==0 and f.x[19]==mount and f.x[21]==handle
    pac=e.arch.pac
    assert pac.auth(peek(e,mount+0x30),0xfb4a000000000000|mount+0x30,'da')==handle
    assert pac.auth(peek(e,mount+0x28),0x5942000000000000|mount+0x28,'da')==peek(e,handle)
    writes=[v for v in e.bus.log[begin:] if v[0]=='w']
    assert [(v[2],len(bytes.fromhex(v[3]))) for v in writes]==[(mount+0x30,8),(mount+0x28,8)]
    f.pc=B+0x81a22f8
    if not run('mount-real-vfsconf-reference',B+0x81a2334):return output()
    assert peek(e,handle+0x1c,4)==1 and peek(e,B+0xab86a90)==0
    assert peek(e,0x2041a8,4)==0 and f.x[19]==mount and f.x[21]==handle
    stages[-1]['semantic']=dict(handle=hex(handle),references=1,mount=hex(mount),pageinv2=True,flags=hex(peek(e,handle+0x40,4)))
    if not call('vnode-spin-startup',0x873043c,{0:B+0xac6a3d0}):return output()
    assert peek(e,B+0xabec9f8,16)==0x11<<64
    if not call('stringpool-rw-startup',0x87303b4,{0:B+0xac6a210}):return output()
    assert peek(e,B+0xab82948,16)==int.from_bytes(bytes.fromhex('00000033000000000000420000000000'),'little')
    # Real parent-function prologue produces saved registers and signed LR.
    S=0x10f000;F=S+0x1d0;f=e.frame
    f.sp=S+0x1e0;f.x[30]=0x10000;f.pc=B+0xa7425cc
    if not run('apfs-parent-prologue',B+0xa7425f4):return output()
    assert f.sp==S and f.x[29]==F
    if not call('EMPTY',0x81a9138,{0:F+0x10}):return output()
    child=peek(e,F+0x10)
    assert child==B+0x40000 and peek(e,child+0x64,4)==1 and peek(e,child+0x60,4)==0
    assert peek(e,child+0xd0)==0x246000 and peek(e,child+0x70,2)==8 and peek(e,child+0x58,2)&0x10
    assert peek(e,0x520004,2)==0 and peek(e,0x530000)==0x200
    stages[-1]['semantic']=dict(child=hex(child),deadvector=hex(peek(e,child+0xd0)),parent_excluded=True)
    # Source-bound skipped-prefix reservation inputs on the existing stack.
    for off,v,n in [(0x40,B+0x40100,8),(0x70,1,8),(0x78,0,8),(0x80,0x226000,8),(0x90,1,4),(0x94,0x20,4),(0x98,0,8)]:
        data,k=e.bus.locate(S+off,n);assert data is not None
        data[k:k+n]=v.to_bytes(n,'little')
        stages.append(dict(caller_input=hex(S+off),value=hex(v),width=n,source='integration section3/IncrementII section6 unexecuted reservation prefix'))
    for reg,v in {19:0x218000,20:0x220000,21:0x216000,22:child,24:0x200000,26:F-0xe0,27:0}.items():f.x[reg]=v
    f.pc=B+0xa7429bc
    if not run('nonzero-apfs-initialize-unlock-return',0x10000):return output()
    assert peek(e,0x200000)==child and peek(e,0x216020)==child
    assert peek(e,0x2160e0)==0x8000 and peek(e,child+0xd0)==peek(e,B+0xae14dd8)
    assert peek(e,0x24401c,4)==2 and peek(e,child+0xb8)==0x245000
    assert peek(e,0x2041a8,4)==0 and peek(e,0x204204,4)==0
    for lock in (0x2160a0,0x225000):assert peek(e,lock+8,8)==0x420000
    pac=e.arch.pac
    authfield=lambda address,diversity:pac.auth(peek(e,address),(address&0xffffffffffff)|(diversity<<48),'da')
    ubc=authfield(child+0x78,0x22de);pager=peek(e,ubc);obj=peek(e,ubc+8)
    assert ubc==B+0x44038 and pager==B+0x48000 and obj==B+0x4c000
    assert authfield(ubc+0x10,0xbfb5)==child and peek(e,ubc+0x18)==0
    assert peek(e,ubc+0x20)==0x8000 and peek(e,ubc+0x28,4)==7
    assert peek(e,pager+4,4)==1 and peek(e,pager+8)==B+0x79d6490
    assert peek(e,pager+0x10)==obj and peek(e,pager+0x18)==child
    assert peek(e,obj+0x50)==pager and peek(e,obj+0x68)==obj
    assert peek(e,obj+0x7c,4)&0x4001c0==0x4001c0
    assert peek(e,child+0x70,2)==1 and peek(e,child+0x72,2)==0x19
    assert authfield(child+0xd8,0xd6ef)==0x214000
    assert peek(e,B+0x40160,4)==2 and peek(e,0x214010,4)==2
    assert peek(e,0x214040)==child and peek(e,0x214048)==B+0x40120
    assert peek(e,child+0x20)==B+0x40100 and peek(e,B+0x40128)==child+0x20
    assert peek(e,0x226000)==0x216000 and peek(e,0x216018)==0x226000
    returns=[v for v in e.bus.log if v[0]=='event' and v[1]==B+0xa742e4c and v[2]==3]
    assert len(returns)==1 and returns[0][5]!=returns[0][7]==f.pc==0x10000
    assert f.x[30]==returns[0][5] and f.sp==S+0x1e0 and f.x[0]==0
    for j,size in enumerate((0x100,0x68,0x20,0x100)):
        assert peek(e,0x520004+j*0x4000,2)==0 and peek(e,0x530000+j*0x4000)==size+(0x100 if j==0 else 0)
    stages[-1]['semantic']=dict(child=hex(child),filesize=0x8000,ubc=hex(ubc),pager=hex(pager),object=hex(obj),pager_refs=1,actual_outer_return=True,signed_lr=hex(f.x[30]),name_refs=2,parent_uses=2,mount_count=2)
    # Direct declared caller ABI, NULL UPL. Physical ownership remains strict.
    f.sp=0x110000
    call('pagein-null-upl',0x84fc60c,{0:child,1:0,2:0,3:0,4:0x4000,5:0,6:0x200010})
    dispatch=[v for v in e.bus.log if v[0]=='event' and v[1]==B+0x84fcb6c and v[2]==3]
    if dispatch:
        assert len(dispatch)==1 and dispatch[0][6]==0x307a and dispatch[0][7]==B+0xa7451a0
        stores=[v for v in e.bus.log if v[0]=='w' and v[1]==B+0x84fcb44]
        assert len(stores)==1
        args=stores[0][2]-0x10
        for offset,value,width in [(0,B+0xab37eb0,8),(8,child,8),(0x10,0,8),(0x18,0,4),(0x20,0,8),(0x28,0x4000,8),(0x30,0,4),(0x38,B+0x8c040,8)]:assert peek(e,args+offset,width)==value
        assert pac.auth(dispatch[0][5],0x307a,'ia')==B+0xa7451a0
        stages[-1]['dispatch']=dict(pageinv2=True,descriptor_index=46,registered_vector=hex(peek(e,child+0xd0)),callback=hex(dispatch[0][7]),args=hex(args),null_upl=True)
    return output()

def main():
    out=D/'chain-checks'/str(time.time_ns());out.mkdir(parents=True)
    values=[]
    for native in (False,True):
        result=execute(native);values.append(result)
        with gzip.open(out/('native.json.gz' if native else 'original.json.gz'),'wt',encoding='utf-8') as stream:json.dump(result,stream)
        last=result['stages'][-1]
        print('native',native,'last',{k:v for k,v in last.items() if k!='frame'},'stop',result['stop'],flush=True)
    comparable=lambda v:{k:x for k,x in v.items() if k!='raw_access'}
    equal=comparable(values[0])==comparable(values[1])
    (out/'result.json').write_text(json.dumps(dict(equal=equal,stops=[v['stop'] for v in values]),indent=2))
    print(out,'equal',equal,flush=True)
    assert equal
if __name__=='__main__':main()
