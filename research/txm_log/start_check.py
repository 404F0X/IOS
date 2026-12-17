"""Compare the serial log-start C producer with 21G101 TXM, through bootargs."""
import argparse
import ctypes as C
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import unicorn as uc
from unicorn import arm64_const as arm

HERE=Path(__file__).resolve().parent
REPO=HERE.parent.parent
sys.path.insert(0,str(HERE.parent/'txm_context'))
from discover import B, target, read_va

U,I,Y=C.c_uint64,C.c_uint32,C.c_uint8
BOOT,STACK,DT,ARGS=0x60000,0x50000,0x200000,0x64000
N=0x8000
FIELDS={'cursor':(0x104b0,U),'base':(0x10440,U),'capacity':(0x10448,U),
        'length':(0x10450,U),'dt':(0x10458,U),'dt_length':(0x10460,U),
        'bootargs':(0x10670,U),'allocated':(0x5cc28,I),'tickets':(0x5c364,I),
        'completed':(0x5c368,I),'dit':(0x1042c,Y),'dt_ready':(0x10468,Y)}

class State(C.Structure):
    _fields_=[(k,t) for k,(_,t) in FIELDS.items()]

class Services(C.Structure):
    _fields_=[('log_va',U),('resolve_status',I)]

class Trace(C.Structure):
    _fields_=[('diagnostic',U),('pages',U*2),('resolve_input',U),('stop',I),('page_count',I)]


def run_case(fn,raw,parsed,dt,name,*,arena=0x100000,log=0x80000,features=0,
             status=0,tree=DT,size=None,image_base=B,loaded=None,dt_va=DT,**initial):
    u=uc.Uc(uc.UC_ARCH_ARM64,uc.UC_MODE_ARM)
    u.ctl_set_cpu_model(arm.UC_CPU_ARM64_MAX)
    for seg in parsed['segments']:
        a=int(seg['vmaddr'],16)
        va=image_base+(a-B)
        u.mem_map(va,seg['vmsize'])
        off=seg['fileoff']
        data=raw[off:off+seg['filesize']] if loaded is None else loaded.read(va,seg['vmsize'])
        u.mem_write(va,data)
    boot=(U*12)()
    boot[2],boot[3],boot[4],boot[6],boot[11]=tree,len(dt) if size is None else size,features,arena,ARGS
    u.mem_map(STACK-0x8000,0x8000)
    u.mem_map(BOOT,0x8000)
    u.mem_write(BOOT,bytes(boot))
    if dt:
        u.mem_map(dt_va,(len(dt)+0x3fff)&~0x3fff)
        u.mem_write(dt_va,dt)
    backing=log if log and not log&0x3fff and log<=2**64-1-N else 0x80000
    buf=(Y*N).from_buffer_copy(b'\xa5'*N)
    u.mem_map(backing,N)
    u.mem_write(backing,bytes(buf))
    s=State(**initial)
    for key,(off,kind) in FIELDS.items():
        assert not any(u.mem_read(image_base+off,C.sizeof(kind))),key
        if key in initial:
            u.mem_write(image_base+off,bytes(kind(initial[key])))
    u.reg_write(arm.UC_ARM64_REG_X19,BOOT)
    u.reg_write(arm.UC_ARM64_REG_SP,STACK)
    pages,queries,events,seen=[],[],[],set()
    executed=0
    def hook(m,pc,n,_):
        nonlocal executed
        off=pc-image_base
        if off in (0x209b4,0x20bdc,0x207f0):
            m.emu_stop()
            return
        if off in (0x215fc,0x21620):
            x0=m.reg_read(arm.UC_ARM64_REG_X0)
            if off==0x215fc:
                pages.append(x0)
            else:
                queries.append(x0)
                if not status:
                    m.mem_write(m.reg_read(arm.UC_ARM64_REG_X1),struct.pack('<Q',log))
                m.reg_write(arm.UC_ARM64_REG_X0,status)
            m.reg_write(arm.UC_ARM64_REG_PC,m.reg_read(arm.UC_ARM64_REG_LR))
            return
        if off not in seen:
            assert bytes(m.mem_read(pc,4))==read_va(raw,parsed,B+off,4)
            seen.add(off)
        executed+=1
        if off in (0x1d754,0x1d7dc,0x1d7ec,0x1ccb4,0x1ccbc,0x1cd64,0x1cdf8,
                   0x207cc,0x4181c,0x20dd4,0x18458):
            events.append(hex(off))
    u.hook_add(uc.UC_HOOK_CODE,hook)
    try:
        u.emu_start(image_base+0x207b0,image_base+0x207f0,count=100000)
    except uc.UcError as err:
        raise RuntimeError((name,hex(u.reg_read(arm.UC_ARM64_REG_PC)),events)) from err
    stop=u.reg_read(arm.UC_ARM64_REG_PC)-image_base
    tr=Trace()
    old=s.tickets
    rc=fn(C.byref(s),boot,C.byref(Services(log,status)),buf,C.byref(tr))
    assert not rc and stop==tr.stop,(name,rc,hex(stop),hex(tr.stop))
    if stop==0x207f0:
        assert u.reg_read(arm.UC_ARM64_REG_SP)==STACK and u.reg_read(arm.UC_ARM64_REG_X19)==BOOT
    else:
        assert u.reg_read(arm.UC_ARM64_REG_X0)==tr.diagnostic+(image_base if stop==0x209b4 else 0)
    assert pages==list(tr.pages[:tr.page_count]) and queries==([tr.resolve_input] if tr.page_count else [])
    state={}
    for k,(off,kind) in FIELDS.items():
        v=int.from_bytes(u.mem_read(image_base+off,C.sizeof(kind)),'little')
        assert v==getattr(s,k),(name,k,v,getattr(s,k))
        state[k]=v
    actual=bytes(u.mem_read(backing,N))
    assert bytes(buf)==actual,(name,actual[:140],bytes(buf)[:140])
    records=[]
    for j in range((s.tickets-old)&0xffffffff):
        at=((old+j)&255)*128
        records.append(actual[at:at+128].split(b'\0')[0].decode())
    assert events.count('0x1cd64')==events.count('0x1cdf8')==len(records)
    return dict(state=state,pc=hex(stop),diagnostic=hex(tr.diagnostic),pages=pages,
                resolve=queries,events=events,logs=records,instructions=executed,unique=len(seen),
                arena=arena,log_va=log,features=features,tree=tree,size=boot[3],initial=initial,
                resolve_status=status),seen


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--firmware',type=Path,default=REPO.parent/'recovered-artifacts/firmware')
    p.add_argument('--output',type=Path,default=REPO.parent.parent/'sptm-boot-region-transition-live/txm-log-start')
    args=p.parse_args()
    raw,parsed=target(args.firmware/'txm.iphoneos.release.im4p.payload')
    dt=(args.firmware/'DeviceTree.j717ap.im4p.payload').read_bytes()
    cases={'cold':{},'dit-wrap':dict(features=1<<48,arena=0x180000,log=0x90000,
            tickets=0xffffffff,completed=0xffffffff,allocated=0xffffc000),
           'repeat':dict(cursor=0x108000,base=0x80000),'existing-log':dict(base=0x80000),
           'missing-arena':dict(arena=0),'unaligned-arena':dict(arena=0x100001),
           'service-error':dict(status=2),'missing-log':dict(log=0),
           'unaligned-log':dict(log=0x80001),'dt-ready':dict(dt_ready=1),
           'dt-empty':dict(size=0),'dt-overflow':dict(size=2**64-1),
           'bootargs-present':dict(bootargs=ARGS)}
    results={}
    all_words=set()
    with tempfile.TemporaryDirectory() as tmp:
        so=Path(tmp)/'start.so'
        subprocess.run(['gcc','-O2','-Wall','-Wextra','-Werror','-std=c11','-shared','-fPIC',
                        str(HERE/'start.c'),'-o',str(so)],check=True)
        fn=C.CDLL(str(so)).txm_log_start
        fn.argtypes=[C.POINTER(t) for t in (State,U,Services,Y,Trace)]
        for key,kw in cases.items():
            results[key],seen=run_case(fn,raw,parsed,dt,key,**kw)
            all_words.update(seen)
    args.output.mkdir(parents=True,exist_ok=True)
    report=dict(uuid=parsed['uuid'][0],dt_bytes=len(dt),cases=results,
                services=['0x215fc','0x21620'],compared_log_bytes=N,
                words={hex(i):read_va(raw,parsed,B+i,4).hex() for i in sorted(all_words)})
    (args.output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print('PASS_TXM_LOG_START',len(results),len(all_words),results['cold'])


if __name__=='__main__':
    main()
