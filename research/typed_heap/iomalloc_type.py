"""New explicit AP function ABIs; original KC words, strict allocation callees."""
from __future__ import annotations
import argparse,gzip,json,sys
from pathlib import Path
import unicorn as uc
from unicorn import arm64_const as ar
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'recovery'))
from rebind_21g93 import KC
B=0xfffffe0000000000
STACK,SP,RET=0x800000,0x800800,0x110000
GPR=[getattr(ar,'UC_ARM64_REG_X'+str(i))for i in range(29)]+[ar.UC_ARM64_REG_FP,ar.UC_ARM64_REG_LR]
WINDOWS=((0x85eccdc,0x85eccf8),(0x8027108,0x8027198))
def load(p):
    with gzip.open(p,'rt')if str(p).endswith('.gz')else open(p)as f:return json.load(f)
def save(p,o):
    p=Path(p);p.parent.mkdir(parents=True,exist_ok=True)
    with gzip.open(p,'wt')if str(p).endswith('.gz')else open(p,'w')as f:json.dump(o,f,indent=2);f.write('\n')
def cases():
    def base(name,flags=0x8064,shared=False,direct=False):
        fields={}
        def put(a,n,v):fields[a]=v.to_bytes(n,'little').hex()
        put(0x200028,4,flags);put(0x200000,8,0x400000);put(0x200008,8,0x500000)
        put(0x200030,8,0x410000);put(0x6001a0,8,0x610000);put(0x610000,2,1)
        put(0x50401c,4,0 if shared else 1);put(STACK,0x1000,int.from_bytes(bytes([0xcc])*0x1000,'little'))
        return dict(name=name,entry=B+(0x8027108 if direct else 0x85eccdc),view=0x200000,
            flags=0xfedcba987654ffff if direct else 0xdeadbeef,return_pc=RET,sp=SP,
            blocks=[dict(address=a,data=s)for a,s in fields.items()],
            mrs=[dict(pc=B+0x802712c,word=0xd538d08b,value=0x600000)],
            provenance='explicit software function ABI, sparse metadata and CPU/percpu inputs; no native initialization claimed')
    def remove(c,a):c['blocks']=[r for r in c['blocks']if r['address']!=a];return c
    rows=[base('wrapper-8004-private'),base('wrapper-4-shared',flags=0x8074,shared=True),
          base('external-flags-mask',direct=True)]
    c=base('explicit-zone-zero-fallback');remove(c,0x200000)
    c['blocks']+=[dict(address=0x200000,data=bytes(8).hex()),dict(address=0x20002c,data=(0x7f000020).to_bytes(4,'little').hex())]
    rows.append(c)
    for name,a in [('missing-flags',0x200028),('missing-zone',0x200000),('missing-stats',0x200008),('missing-percpu',0x50401c)]:
        rows.append(remove(base(name),a))
    c=base('missing-tpidr');c['mrs']=[];rows.append(c)
    return rows
def run(c,words):
    m=uc.Uc(uc.UC_ARCH_ARM64,uc.UC_MODE_ARM);pages=set()
    def mapped(a,data):
        for p in range(a&~4095,(a+len(data)+4095)&~4095,4096):
            if p not in pages:m.mem_map(p,4096);pages.add(p)
        m.mem_write(a,data)
    for a,w in words.items():mapped(a,w)
    for r in c['blocks']:mapped(r['address'],bytes.fromhex(r['data']))
    mapped(RET,b'\xc0\x03\x5f\xd6')
    for i,r in enumerate(GPR):m.reg_write(r,0xc0de0000+i)
    m.reg_write(GPR[0],c['view']);m.reg_write(GPR[1],c['flags']);m.reg_write(GPR[30],RET);m.reg_write(ar.UC_ARM64_REG_SP,c['sp'])
    trace=[];accesses=[];events=[];call=[];position=0;stopped={}
    def halt(pc,status,missing=0,width=0):stopped.update(stop=pc,status=status,missing=missing,width=width);m.emu_stop()
    def backed(a,n):return any(r['address']<=a and a+n<=r['address']+len(bytes.fromhex(r['data']))for r in c['blocks'])
    def code(_,pc,n,data):
        nonlocal position
        if pc in (B+0x8088eb0,B+0x8026c54):
            call.append(dict(target=pc,arguments=[m.reg_read(r)for r in GPR[:4]],return_pc=m.reg_read(GPR[30])))
            halt(pc,4);return
        raw=words.get(pc)
        if raw is None:halt(pc,4,pc);return
        word=int.from_bytes(raw,'little')
        if word==0xd538d08b:
            if position>=len(c['mrs']):halt(pc,3,word,8);return
            r=c['mrs'][position];assert(r['pc'],r['word'])==(pc,word)
            position+=1;events.append(dict(kind=8,pc=pc,operand=word,value=r['value']))
            m.reg_write(GPR[11],r['value']);m.reg_write(ar.UC_ARM64_REG_PC,pc+4)
        elif word==0xd503237f:m.reg_write(ar.UC_ARM64_REG_PC,pc+4)
        trace.append(pc)
    def read(_,access,a,n,v,data):
        pc=m.reg_read(ar.UC_ARM64_REG_PC)
        if not backed(a,n):halt(pc,1,a,n);return
        accesses.append(['r',pc,a,n,bytes(m.mem_read(a,n)).hex()])
    def write(_,access,a,n,v,data):
        pc=m.reg_read(ar.UC_ARM64_REG_PC)
        if not backed(a,n):halt(pc,2,a,n);return
        accesses.append(['w',pc,a,n,(v&((1<<(8*n))-1)).to_bytes(n,'little').hex()])
    def invalid(_,access,a,n,v,data):halt(m.reg_read(ar.UC_ARM64_REG_PC),1,a,n);return False
    m.hook_add(uc.UC_HOOK_CODE,code);m.hook_add(uc.UC_HOOK_MEM_READ,read);m.hook_add(uc.UC_HOOK_MEM_WRITE,write);m.hook_add(uc.UC_HOOK_MEM_INVALID,invalid)
    try:m.emu_start(c['entry'],0,count=1000)
    except uc.UcError:
        if not stopped:raise
    assert stopped,('unmodeled',c['name'])
    return dict(**stopped,trace=trace,instructions=len(trace),accesses=accesses,events=events,calls=call,mrs_position=position,
        registers=[m.reg_read(r)for r in GPR],sp=m.reg_read(ar.UC_ARM64_REG_SP),
        final_blocks=[dict(address=r['address'],data=bytes(m.mem_read(r['address'],len(bytes.fromhex(r['data'])))).hex())for r in c['blocks']],
        target_saved_before_C=True,PAC='explicit opaque caller-return ABI; native keys and authentication not modeled')
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
    p.add_argument('--output',type=Path,default=Path('../../typed-iomalloc-type'));a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True)
    assert not(a.output/'checks.json').exists(),'accepted new input is cached; do not replay'
    k=KC(a.kernel);words={pc:k.word(pc)[0]for lo,hi in WINDOWS for pc in range(B+lo,B+hi,4)}
    for pc in (B+0x8088eb0,B+0x8026c54):words[pc]=k.word(pc)[0]
    source=dict(build='21G93',kernel=str(a.kernel),windows=WINDOWS,words=[[hex(pc),v.hex()]for pc,v in words.items()],
        hypothesis='exact typed front end consumes current-Bus metadata and selects real zone/shared/fallback callee arguments; missing inputs remain strict',
        upstream='xnu-10063.141.1 IOLib.cpp:1206-1232; kalloc.c:2561-2580,2817-2829',
        native_Bus_modified=False,allocator_success_services=0)
    save(a.output/'source.json',source);inputs=cases();save(a.output/'inputs.json.gz',inputs);targets={}
    for c in inputs:
        path=a.output/(c['name']+'-target.json.gz')
        t=load(path)if path.exists()else run(c,words)
        if not path.exists():save(path,t)
        targets[c['name']]=t
    save(a.output/'targets.json.gz',targets)
    print({n:dict(status=t['status'],stop=hex(t['stop']),instructions=t['instructions'])for n,t in targets.items()})
if __name__=='__main__':main()
