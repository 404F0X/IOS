"""Bounded new AP function ABIs; execute original21G93 words, never AP start."""
from __future__ import annotations
import argparse,gzip,json,struct,sys
from pathlib import Path
import unicorn as uc
from unicorn import arm64_const as ar
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'recovery'))
from rebind_21g93 import KC
from mmu_runtime_callbacks_check import save
from mmu_runtime_device_mapper_check import compressed

B=0xfffffe0000000000
STACK=0x800000
RET=0x110000
WINDOWS=((0x8ea1c64,0x8ea1cb4),(0x8ea1d4c,0x8ea1e38),
         (0x8ecc9b8,0x8eccbb8),(0x7fc0a50,0x7fc0b2c))
GPR=[getattr(ar,'UC_ARM64_REG_X'+str(i))for i in range(29)]+[ar.UC_ARM64_REG_FP,ar.UC_ARM64_REG_LR]

def make_cases():
    def base(name,entry):
        return dict(name=name,entry=B+entry,registers=[0]*30+[RET],sp=STACK+0x400,
            blocks=[dict(address=STACK,data=bytes([0xcc])*0x2000)],
            device_writes=[],logging_sink=False,barrier_sink=False,
            provenance='independent explicit software function/interior ABI, not native AP/firmware RAM')
    def block(c,a,n):c['blocks'].append(dict(address=a,data=bytes([0xcc])*n))
    def put(c,a,n,v):
        row=next(r for r in c['blocks']if r['address']<=a and a+n<=r['address']+len(r['data']))
        p=a-row['address'];row['data']=row['data'][:p]+v.to_bytes(n,'little')+row['data'][p+n:]
    def alloc(name,size,nodes):
        c=base(name,0x8ea1d4c);block(c,0x200000,0x10)
        c['registers'][0:2]=[0x200000,size];put(c,0x200000,8,0x210000 if nodes else 0);put(c,0x20000c,4,0)
        for i,(free,length,offset)in enumerate(nodes):
            a=0x210000+i*0x100;block(c,a,0x20)
            for off,width,v in [(0,8,a+0x100 if i+1<len(nodes)else 0),(8,8,a-0x100 if i else 0),
                                (0x10,1,free),(0x14,4,offset),(0x18,4,length)]:put(c,a+off,width,v)
        return c
    cases=[alloc('exact-180',0x180,[(1,0x180,0x80)]),
        alloc('align-17f-to180',0x17f,[(1,0x180,0x80)]),
        alloc('skip-busy-and-short',0x180,[(0,0x200,0),(1,0x100,0x200),(1,0x180,0x300)]),
        alloc('empty-list',0x174,[]),alloc('zero-size',0,[]),
        alloc('split-needs-native-typed',0x174,[(1,0x40000,0)])]
    c=base('constructor-needs-native-typed',0x8ea1c64);block(c,0x200000,0x10)
    c['registers'][0:3]=[0x200000,0x40000,0];cases.append(c)
    for extra in(0,0x200000):
        c=alloc('writer-'+('extra'if extra else'no-extra'),0x174,[(1,0x180,0x80)])
        c.update(entry=B+0x8ecc9b8,logging_sink=False,barrier_sink=True,device_writes=[0x99000020,0x99000024,0x9900003c])
        d=0x300000;command=0x600000;ipc=0x600100;channel=0x600200;extra_desc=0x600300
        for a,n in((d,0xf000),(0x400000,0x400),(0x500000,0x100),(0x600000,0x400),(B+0x7c26e48,8)):block(c,a,n)
        for off,width,v in [(0x400,8,0x200000),(0x420,8,command),(0x428,8,ipc),(0x418,8,channel),
            (0xcd,1,bool(extra)),(0x348,4,0x700000),(0x430,4,0x12345678),(0x438,8,0x500000),
            (0xb4,1,0),(0xe8,4,0x20),(0xec,4,0x24),(0x104,4,0x3c),(0x2a0,8,0x99000000),
            (0x1d0,8,0x234567890000),(0xe0ac,4,0x10441),(0xe120,4,0x20)]:put(c,d+off,width,v)
        for a,v in((command,0x40000),(command+0x10,0x123456780000),(command+0x28,0x400000),
                    (ipc+0x10,0x3456789a0000),(channel+0x10,0x456789ab0000),
                    (extra_desc+0x10,0x56789abc0000),(B+0x7c26e48,0xabcdef01)):
            put(c,a,8,v)
        row=next(r for r in c['blocks']if r['address']==0x500000);row['data']=bytes((j*29+7)&255 for j in range(0x100))
        x=c['registers'];x[19]=d;x[21]=0xe00002da;x[22]=extra;x[25]=0x1111;x[26]=0x2222;x[27]=0x3333
        x[28]=d+0xe0a8;x[29]=STACK+0x1000
        put(c,x[29]-0xf8,8,extra_desc);cases.append(c)
    return cases

def encode_case(c):
    return dict(c,blocks=[dict(address=r['address'],data=r['data'].hex())for r in c['blocks']])

def run_case(c,words,*,strict_callees=None):
    if strict_callees is None:strict_callees={B+0x85eccdc,B+0x85cbe00}
    machine=uc.Uc(uc.UC_ARCH_ARM64,uc.UC_MODE_ARM);pages=set()
    def map_bytes(a,data):
        for page in range(a&~0xfff,(a+len(data)+0xfff)&~0xfff,0x1000):
            if page not in pages:machine.mem_map(page,0x1000);pages.add(page)
        machine.mem_write(a,data)
    for pc,raw in words.items():map_bytes(pc,raw)
    for r in c['blocks']:map_bytes(r['address'],r['data'])
    for a in c['device_writes']:map_bytes(a,bytes(4))
    map_bytes(RET,b'\xc0\x03\x5f\xd6')
    for reg,v in zip(GPR,c['registers']):machine.reg_write(reg,v)
    machine.reg_write(ar.UC_ARM64_REG_SP,c['sp'])
    trace=[];accesses=[];events=[];calls=[];strict=[];stop=[0];error=[0]
    def halt(pc,kind,missing=0,width=0):stop[0]=pc;error[0]=kind;strict.append([pc,kind,missing,width]);machine.emu_stop()
    def backed(a,n):return any(r['address']<=a and a+n<=r['address']+len(r['data'])for r in c['blocks'])
    def code(_,pc,size,user):
        if pc==RET or pc==B+0x8eccbb8:stop[0]=pc;machine.emu_stop();return
        if pc in strict_callees and pc!=B+0x85cbe00:halt(pc,4);return
        if pc==B+0x85cbe00:
            args=[machine.reg_read(r)for r in GPR[:8]];calls.append(dict(pc=pc,arguments=args,return_pc=machine.reg_read(ar.UC_ARM64_REG_LR)))
            halt(pc,4);return
        raw=words.get(pc)
        if raw is None:halt(pc,4,pc);return
        trace.append(pc);w=int.from_bytes(raw,'little')
        if w==0xd503237f: # PACIBSP: explicit PAC-opaque caller-return ABI
            machine.reg_write(ar.UC_ARM64_REG_PC,pc+4)
        elif w==0xd65f0fff:machine.reg_write(ar.UC_ARM64_REG_PC,machine.reg_read(ar.UC_ARM64_REG_LR))
        elif w==0xd5033e9f:
            if not c['barrier_sink']:halt(pc,3,14);return
            events.append(dict(kind='DSB ST',pc=pc,after_access=len(accesses)))
    def read(_,access,address,size,value,user):
        pc=machine.reg_read(ar.UC_ARM64_REG_PC)
        if not backed(address,size):halt(pc,1,address,size);return
        accesses.append(['r',pc,address,size,bytes(machine.mem_read(address,size)).hex()])
    def write(_,access,address,size,value,user):
        pc=machine.reg_read(ar.UC_ARM64_REG_PC)
        if not backed(address,size)and not(address in c['device_writes']and size==4):halt(pc,2,address,size);return
        accesses.append(['w',pc,address,size,(value&((1<<(8*size))-1)).to_bytes(size,'little').hex()])
    def missing(_,access,address,size,value,user):
        halt(machine.reg_read(ar.UC_ARM64_REG_PC),1 if access==uc.UC_MEM_READ_UNMAPPED else 2,address,size);return False
    machine.hook_add(uc.UC_HOOK_CODE,code);machine.hook_add(uc.UC_HOOK_MEM_READ,read)
    machine.hook_add(uc.UC_HOOK_MEM_WRITE,write);machine.hook_add(uc.UC_HOOK_MEM_INVALID,missing)
    try:machine.emu_start(c['entry'],0,count=20000)
    except uc.UcError:
        if not error[0]:raise
    assert stop[0],('instruction budget/unmodeled target',c['name'])
    return dict(target_saved_before_check=True,status=error[0],stop=stop[0],strict=strict,
        registers=[machine.reg_read(r)for r in GPR],sp=machine.reg_read(ar.UC_ARM64_REG_SP),
        accesses=accesses,events=events,calls=calls,instructions=len(trace),trace=trace,
        final_blocks=[dict(address=r['address'],data=bytes(machine.mem_read(r['address'],len(r['data']))).hex())for r in c['blocks']],
        Device=[r for r in accesses if r[0]=='w'and r[2]in c['device_writes']],
        PAC='explicit opaque caller-return ABI; native PAC keys/authentication not covered')

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
    p.add_argument('--output',type=Path,default=Path('../../ane-driver-handshake'))
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True);assert not(a.output/'targets.json.gz').exists()
    k=KC(a.kernel);words={}
    for lo,hi in WINDOWS:
        for pc in range(B+lo,B+hi,4):words[pc]=k.word(pc)[0]
    for pc in(B+0x85eccdc,B+0x85cbe00):words[pc]=k.word(pc)[0]
    save(a.output/'source.json',dict(build='21G93',kernel=str(a.kernel),windows=WINDOWS,
        code_owner='com.apple.driver.AppleH16ANEInterface; memcpy in kernel',
        words=[[hex(pc),v.hex()]for pc,v in words.items()],native_inputs_produced=False,
        hypothesis='bounded existing-node offset allocation produces the offset consumed by the actual ANE_Init handshake writer and its ordered GPIO publication; real typed allocation remains strict',
        logging='strict85CBE00; independent8ECCA9C interior ABI is separately labeled, not a proven log return',
        barrier='explicit serialized software Bus DSB ST completion, not physical hardware',
        PAC='opaque caller-return ABI only; no native signing inputs'))
    cases=make_cases();targets={};effective=[]
    def saved_target(c):
        path=a.output/(c['name']+'-target.json.gz')
        if path.exists():
            with gzip.open(path,'rt')as f:result=json.load(f)
        else:
            result=run_case(c,words);compressed(path,result)
        return result
    for c in cases:
        if c['name'].startswith('writer-'):
            c['name']=c['name'].replace('writer-','writer-prefix-')
            effective.append(c);targets[c['name']]=saved_target(c)
            prefix=targets[c['name']]
            assert prefix['status']==4 and prefix['stop']==B+0x85cbe00
            post=dict(c,name=c['name'].replace('writer-prefix-','writer-post-log-'),entry=B+0x8ecca9c,
                registers=list(prefix['registers']),sp=prefix['sp'],
                blocks=[dict(address=r['address'],data=bytes.fromhex(r['data']))for r in prefix['final_blocks']],
                provenance='independent post-log interior ABI with explicitly retained prefix state; log implementation/return is unresolved, not executed or replayed')
            effective.append(post);targets[post['name']]=saved_target(post)
        else:effective.append(c);targets[c['name']]=saved_target(c)
    compressed(a.output/'inputs.json.gz',[encode_case(c)for c in effective])
    compressed(a.output/'targets.json.gz',targets)
    print({n:dict(status=t['status'],stop=hex(t['stop']),instructions=t['instructions'])for n,t in targets.items()})
if __name__=='__main__':main()
