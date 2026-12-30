"""Recover the actual caller, allocation and no-path constructor frame.

The earlier queries started at A6FA73C. Use the matching A7EB124 caller
and only project frame fields from before the query. Keep live results,
including device accounting, per actor. No log or return is synthesized.
"""
import argparse
import copy
from pathlib import Path

from apfs_device_property_check import (ACTORS,B,KC,LIVE,END as ENTRY,ctor,
    compressed,drive,load,memory,parent,put,save,select,value)
from apfs_device_geometry_check import DESC
from apfs_device_buffers_check import APFS_BYTES,ZONE_BASE

CALLER=B+0xa7eb034
CONSTRUCTOR=B+0xa6fa650
BACK=B+0xa7eb128
PLATFORM=B+0x7a65668
CPU=B+0x1d200000
ALGORITHM=B+0xae14d88
VIEW=B+0x7f6b0b0
ZONE=ZONE_BASE+parent.DEVICE_ID*0xc0
CACHE=B+0x1d204000
STATS=CACHE+0x80
LOG=B+0xa737e40
PRINTF=B+0x80374a4


def add_words(k,words,spans):
    decoder=parent.Cs(parent.CS_ARCH_ARM64,parent.CS_MODE_ARM)
    for lo,hi in spans:
        for pc in range(B+lo,B+hi,4):
            raw=k.word(pc)[0];i=next(decoder.disasm(raw,pc))
            words[0][pc]=raw;words[1][pc]=(i.mnemonic,i.op_str)
    return words


def image(k):
    return add_words(k,parent.image(k),[(0xa7eb034,0xa7eb12c),(0xa701790,0xa70183c),
        (0x81664f0,0x8166500),(0xa6fa650,0xa6fa6b8),(0xa6fa738,0xa6fa73c),
        (0xa6fa8e4,0xa6fa8e8),(0xa6fa9c4,0xa6fab4c),(0xa737e40,0xa737e6c),
        (0xa7eb2e8,0xa7eb35c)])


def caller(root,helpers,k,words):
    for c in helpers.values():
        # Parent FP = SP + 0x200 after STP -0x60, ADD +0x50 and SUB 0x1B0.
        sp=c['sp']+0xd0
        assert sp==c['outer_frame_layout']['parent_sp']
        ctor.add(c,ctor.STACK+0x4000,0x1000,0xcc)
        c.update(entry=CALLER,sp=sp+0x210)
        c['registers'][:3]=[DESC,0,sp+0x220]
        c['registers'][30]=ctor.END
        assert parent.declare(c,k,ALGORITHM,8)==bytes(8)
    start=drive(root/'caller',helpers,words,k,CONSTRUCTOR)
    assert start[-1]['strict']==[[1,B+0x81664f8,PLATFORM,8]],start[-1]
    for a,c in helpers.items():
        compressed(root/f'missing-platform-{a}.json.gz',c)
        parent.dictionary.replace(c,PLATFORM,8,CPU)
        parent.dictionary.replace(c,CPU+0x13,1,4)
        c['platform_profile']='software platform byte +13 bit 2 set'
    tail=drive(root/'call',helpers,words,k,CONSTRUCTOR)
    assert not tail[-1]['strict'],tail[-1]
    for a,c in helpers.items():
        x=c['registers'];cells=memory(c['blocks'])
        assert x[19]==x[0]==DESC and x[1]==x[29]-0xf8==c['sp']+0x108
        assert value(cells,x[1])==0 and x[30]==BACK
        assert value(cells,ALGORITHM)==B+0xa70186c
    return dict(start=start,tail=tail)


def allocate(root,helpers,k,words,d):
    for c in helpers.values():
        # In this earlier context the carrier is a free, clean wrapper.
        parent.dictionary.replace(c,d,0x568)
        raw=parent.declare(c,k,VIEW+0x28,8)
        assert int.from_bytes(raw[4:],'little')&0xfffff8==0x568
    start=drive(root/'typed-view',helpers,words,k,B+0xa6fa6a0)
    assert start[-1]['strict']==[[1,B+0x802711c,VIEW,8]],start[-1]
    for a,c in helpers.items():
        compressed(root/f'missing-device-zone-{a}.json.gz',c)
        for addr,n in [(VIEW,16),(ZONE,0xc0),(CACHE,0x50),(STATS,0x30)]:
            ctor.add(c,addr,n)
        for p,v,n in [(VIEW,ZONE,8),(VIEW+8,STATS,8),(ZONE,ZONE,8),(ZONE+8,STATS,8),
                      (ZONE+0x34,0x568,2),(ZONE+0x40,CACHE,8),(CACHE+4,1,2),
                      (CACHE+8,CACHE+0x40,8),(CACHE+0x40,d,8),(STATS+0x1c,1,4)]:
            put(c,p,v,n)
    tail=drive(root/'allocate',helpers,words,k,B+0xa6fa6a0)
    assert not tail[-1]['strict'],tail[-1]
    for c in helpers.values():
        cells=memory(c['blocks'])
        assert c['registers'][19]==d and value(cells,CACHE+4,2)==0
        assert value(cells,STATS)==0x568
    return dict(start=start,tail=tail)


def recover(root,cases,k,words):
    helpers=copy.deepcopy(cases)
    sp=cases['target']['sp'];device=cases['target']['registers'][19]
    outer=caller(root,helpers,k,words)
    allocated=allocate(root,helpers,k,words,device)
    for a,c in helpers.items():
        # A6FA6A0..6AC already ran in apfs_device_buffers_check. Its X8
        # is dead at the next load. Keep the two buffer charges as well.
        assert cases[a]['registers'][25]==APFS_BYTES
        c['registers'][25]=cases[a]['registers'][25];c['entry']=B+0xa6fa6b0
    path=drive(root/'path',helpers,words,k,B+0xa6fa73c)
    assert path[-1]['strict']==[[1,B+0xa6fa6b0,DESC+0x10,8]],path[-1]
    for a,c in helpers.items():
        compressed(root/f'missing-path-{a}.json.gz',c)
        ctor.add(c,DESC+0x10,8)
    absent=drive(root/'no-path',helpers,words,k,B+0xa6fa73c)
    assert not absent[-1]['strict'],absent[-1]
    for c in helpers.values():c['entry']=B+0xa6fa8e4
    spill=drive(root/'output-slot',helpers,words,k,B+0xa6fa8e8,stack_pcs=(B+0xa6fa8e4,))
    assert not spill[-1]['strict'],spill[-1]
    for a,c in helpers.items():
        cells=memory(c['blocks']);live=cases[a];old=memory(live['blocks'])
        assert c['sp']==sp and value(cells,device+0x560)==0
        assert value(cells,sp+0x50)==sp+0x1d8 and value(cells,sp+0xc8)==BACK
        assert value(cells,sp+0xc0)==sp+0x2d0
        assert value(cells,APFS_BYTES)==value(old,APFS_BYTES)
        # Project only actual constructor/callback stores. The provisional
        # geometry carrier's untouched bytes are 0xcc, while the new typed
        # allocation is clean. Keep the recovered path and saved registers.
        fields=[(0,16),(0x38,0x30),(0x4b8,9),(0x4d8,8),(0x4f0,0x1c),(0x510,8)]
        if value(old,device+0x4fc,4):
            fields.extend([(0x68,8),(0x78,4),(0x90,8),(0xa0,4)])
        written={off+j for off,n in fields for j in range(n)}
        assert all(old[device+j]==0xcc and cells[device+j]==0
                   for j in range(0x560) if j not in written)
        spans=[(device+off,n) for off,n in fields]
        for addr,n in spans+[(ctor.STACK,sp+0x50-ctor.STACK),(sp+0x58,0x18)]:
            parent.limits.omit(c,addr,n)
            c['blocks'].append(dict(address=addr,data=bytes(old[addr+j] for j in range(n)).hex()))
        live.update(blocks=c['blocks'],caller_profile='A7EB124, optional argument and descriptor path null',
            platform_profile=c['platform_profile'],device_output=sp+0x1d8)
        compressed(root/f'framed-{a}.json.gz',live)
    return dict(caller=outer,allocation=allocated,path=path,no_path=absent,spill=spill)


def run(args):
    k=KC(args.kernel);words=image(k);reports=[]
    for w in (0,1):
        root=args.output/f'w{w}'
        cases={a:load(args.parent/f'w{w}'/f'{a}.json.gz') for a in ACTORS}
        assert all(c['entry']==ENTRY for c in cases.values())
        frame=recover(root,cases,k,words)
        log=drive(root/'log',cases,words,k,PRINTF)
        assert not log[-1]['strict'],log[-1]
        for a,c in cases.items():
            x=c['registers'];cells=memory(c['blocks'])
            assert x[:2]==[B+0x795b298,c['sp']+0x20] and x[30]==B+0xa737e60
            assert [value(cells,x[1]+8*j) for j in range(4)]==[B+0x795b28f,0x12f,0,0]
            assert value(cells,c['device_output'])==0
            compressed(root/f'{a}.json.gz',c)
        reports.append(dict(writable=w,frame=frame,log=log))
    status='PASS_APFS_DEVICE_CALLER'
    save(args.output/'compact.json',dict(status=status,reports=reports,
        entry=hex(ENTRY),stop=hex(PRINTF),caller=hex(BACK),hardware_input=False))
    print(status,len(reports),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-device-property')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-device-caller')
    run(p.parse_args())
