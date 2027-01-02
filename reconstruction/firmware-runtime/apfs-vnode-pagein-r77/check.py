"""Corrected registration prefix on one persistent state per engine."""
import gzip,hashlib,json,time
from registration import create,D,B
from runtime import StrictImage,SoftwarePAC

def assertions(engine,relocate):
    bus=engine.bus;image=bus.image
    source=StrictImage(image.raw,0x8000,image.fixups,SoftwarePAC(engine.arch.pac.keys))
    source.segments=list(image.segments)
    def initial(a,n=8):return int.from_bytes(source.read(a,n),'little')
    def final(a,n=8):
        data,k=bus.locate(a,n)
        return int.from_bytes(bytes(data[k:k+n]) if data is not None else image.read(a,n),'little')
    slots={initial(B+0xab30a40+i*8):i for i in range(63)}
    assert final(B+0xab86b50,4)==63
    assert final(B+0xab37eb0,4)==46
    for descriptor,index in slots.items():assert final(descriptor,4)==index
    vector=B+0x80400+(0xc00 if relocate else 0)
    for ordinal in range(6):
        record=initial(B+0xae13cb8+ordinal*8);storage=initial(record);pairs=initial(record+8)
        actual=final(storage);assert actual==vector+ordinal*504
        expected={}
        for j in range(128):
            descriptor=initial(pairs+j*16)
            if not descriptor:break
            expected[slots[descriptor]]=initial(pairs+j*16+8)
        else:raise AssertionError('unterminated source pairs')
        assert 0 in expected
        for i in range(63):assert final(actual+8*i)==expected.get(i,expected[0]),(ordinal,i)
    handle=B+0xab30608;record=B+0x84040+(0x60 if relocate else 0);oid=B+0x88040+(0x50 if relocate else 0)
    assert final(B+0xae14cc8)==handle and final(handle)==B+0x7f6a1d8
    assert final(handle+0x18,4)==24 and final(B+0xab30c44,4)==25
    assert final(B+0xab30c40,4)==24 and final(B+0xab86b40,13)==1<<24
    assert final(B+0xab869b8,4)==4 and final(B+0xab869bc,4)==4
    assert final(handle-0x60+0x30)==handle and final(handle+0x30)==0
    assert final(handle+0x48)==vector and final(handle+0x50)==378
    assert final(handle+0x58)==oid and final(B+0x7a810a8)==oid
    assert final(0x504006,2)==1 and final(0x519110)==record
    for cache,stats,size in [(0x500000,0x50c000,0xc00),(0x504000,0x510000,0x60),(0x508000,0x514000,0x50)]:
        assert final(cache+4,2)==0 and final(stats)==size
        assert final(stats+8)==(0x60 if cache==0x504000 else 0)
    assert final(0x2041a8,4)==0 and final(0x204204,4)==0
    assert final(B+0xabf4f78,16)==int.from_bytes(bytes.fromhex('00000033000000000000420000000000'),'little')
    assert final(B+0xab43ce8,4)==1
    assert final(B+0xab86a90)==0 and final(B+0xab86b38)==0
    events=[e for e in bus.log if e[0]=='event' and e[1]==B+0x81d0308 and e[2]==3]
    assert len(events)==1 and events[0][5]!=events[0][7]
    assert engine.frame.x[30]==events[0][5] and engine.frame.pc==events[0][7]==B+0xa714c60
    return dict(vector_base=hex(vector),handle=hex(handle),typeid=24,slots=378,record_freed=hex(record),sysctl=hex(oid))

def run(native,relocate):
    engine,manifest=create(native,relocate)
    run=lambda:engine.run() if native else engine.run({B+0x8198414,B+0xa714c60,0x10000})
    stop=run()
    if not stop:
        assert engine.frame.pc==0x10000
        assert engine.bus.image.read(B+0xabf4f78,16)==bytes.fromhex('00000033000000000000420000000000')
        assert int.from_bytes(engine.bus.image.read(B+0xab43ce8,4),'little')==1
        engine.frame.pc=B+0x81983cc
        stop=run()
    if not stop:
        assert engine.frame.pc==B+0x8198414
        # Declared next caller entry, no register/frame or memory restoration.
        engine.frame.pc=B+0xa714b50;engine.frame.x[30]=0x10000
        stop=engine.run(B+0xa714b64) if native else engine.run({B+0xa714b64})
        assert not stop and engine.frame.sp==0x10feb0 and engine.frame.x[29]==0x10ff20
        engine.frame.pc=B+0xa714bfc
        stop=run()
    f=engine.frame;bus=engine.bus
    semantic=assertions(engine,relocate) if not stop else None
    return dict(stop=stop,semantic=semantic,frame=bytes(f).hex(),log=bus.log,logical=bus.logical,raw_access=bus.raw_access,overlay={hex(a):v for a,v in bus.image.overlay.items()},anonymous={hex(a):bytes(d).hex() for a,d in bus.regions.items()},tokens=sorted((list(k)+[v] for k,v in engine.arch.pac.tokens.items())),manifest=manifest)

def main():
    out=D/'checks'/str(time.time_ns());out.mkdir(parents=True)
    for relocate in (False,True):
        a=run(False,relocate);b=run(True,relocate)
        for label,value in [('original',a),('native',b)]:
            with gzip.open(out/(label+('-relocated' if relocate else '')+'.json.gz'),'wt',encoding='utf-8') as stream:json.dump(value,stream)
        equal={k:v for k,v in a.items() if k!='raw_access'}=={k:v for k,v in b.items() if k!='raw_access'}
        print('relocate',relocate,'equal',equal,'stops',a['stop'],b['stop'],flush=True)
        assert equal
        assert not b['stop']
    print(out)
if __name__=='__main__':main()
