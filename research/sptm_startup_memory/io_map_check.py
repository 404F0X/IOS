"""One new same-RAM I/O mapping continuation; no new mapping inputs."""
import argparse
import copy
import ctypes as C
from datetime import datetime,timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import traceback

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from research.sptm_startup_memory.record_check import restore,Arch as RecordArch
from research.sptm_startup_memory.io_map import IOMapMixin,resume,B
from research.sptm_startup_memory.io_map_words import WORDS,SPANS
from research.sptm_startup_memory.sort_check import raw_original,state_json
from research.sptm_startup_memory.check import Services as AllocServices,Read as AllocRead,Write as AllocWrite,Service as AllocService,Result as AllocResult

U=C.c_uint64
Read=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_uint,C.POINTER(U))
Write=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_uint,U)
Call=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.POINTER(U),C.c_uint)
class IOServices(C.Structure):
    _fields_=[('context',C.c_void_p),('read',Read),('write',Write),('call',Call)]
class IOResult(C.Structure):
    _fields_=[('mapped',U),('stop_pc',U)]
class Arch(IOMapMixin,RecordArch):pass


def model(lib,data,args):
    ram=bytearray(data);calls=[];unresolved=[];allocations=[]
    def readbytes(a,n):
        assert B<=a<=B+len(ram)-n
        return bytes(ram[a-B:a-B+n])
    @AllocRead
    def aread(ctx,a,out,n):C.memmove(out,readbytes(a,n),n);return 0
    @AllocWrite
    def awrite(ctx,a,source,n):
        assert B<=a<=B+len(ram)-n
        ram[a-B:a-B+n]=C.string_at(source,n);return 0
    @AllocService
    def aservice(ctx,pc,x0,x1,out):
        unresolved.append(dict(pc=hex(pc),x0=hex(x0),x1=hex(x1)))
        assert pc==B+0x8d558,'current saved state needs missing PA alias'
        return 1
    alloc=AllocServices(None,aread,awrite,aservice)
    @Read
    def read(ctx,a,n,out):out[0]=int.from_bytes(readbytes(a,n),'little');return 0
    @Write
    def write(ctx,a,n,value):
        assert B<=a<=B+len(ram)-n
        ram[a-B:a-B+n]=value.to_bytes(n,'little');return 0
    @Call
    def call(ctx,pc,values,count):
        vector=list(values[:count]);calls.append(dict(pc=hex(pc),arguments=vector))
        assert pc==B+0x87de4 and count==6
        result=AllocResult()
        rc=lib.sptm_boot_io_reserve_prefix(C.byref(alloc),B,values,C.byref(result))
        allocations.append(dict(result=rc,physical=hex(result.physical),stop_pc=hex(result.stop_pc)))
        return rc
    services=IOServices(None,read,write,call);result=IOResult()
    rc=lib.sptm_boot_io_map(C.byref(services),B,args[0],args[1],args[2],C.byref(result))
    return ram,dict(result=rc,stop_pc=hex(result.stop_pc),calls=calls,
        unresolved=unresolved,reservation_result=allocations)


def run(a,out):
    p,old,kb,ka=restore(a)
    assert p.state['pc']==B+0x8a27c
    arch=Arch(old.provider,p.bank_arch,p.memory,p.state,key_b=kb,key_a=ka,
        cpu_context=old.cpu_context,finite=p.finite,pipeline_arch=old.pipeline_arch,
        scope_inventory=old.scope_inventory)
    arch.local_epoch=old.local_epoch;arch.token=p.token;arch.window=old.window
    arch.last_dsb=old.last_dsb;arch.completed_requests=copy.deepcopy(old.completed_requests)
    arch.unmap_window=copy.deepcopy(old.unmap_window)
    p.route.a=arch
    sys.path.insert(0,str(ROOT/'research/txm_sptm_panic'))
    from panic_target import images,image_read
    sources=images(a.artifact_root)
    for pc,(word,_) in WORDS.items():assert image_read(sources,B+pc,4)==word.to_bytes(4,'little'),hex(pc)
    before=bytes(p.backing.data);initial=copy.deepcopy(p.state);first=len(p.domain.events)
    identities=id(p.state),id(p.backing),id(p.memory),id(p.domain),id(p.finite)
    (out/'entry.ram.bin').write_bytes(before)
    (out/'entry.json').write_text(json.dumps(state_json(initial),indent=2)+'\n')
    try:
        resume(p.route,p.token)
        raise AssertionError('saved input unexpectedly completed mapping')
    except Exception as exc:
        if not hasattr(exc,'pc') or not hasattr(exc,'why'):raise
        stop=dict(pc=hex(exc.pc),reason=exc.why)
        assert exc.pc==B+0x947d4,stop
    raw,frame,effects,visited,auth=raw_original(before,initial,kb,ka,
        code_words=arch.code_words,boundary=B+0x947d4)
    assert {k:p.state[k] for k in frame}==frame,'all Frame fields'
    assert bytes(p.backing.data)==raw,'complete RAM'
    events=p.domain.events[first:]
    native=[[('w' if e['kind']=='write' else 'r'),e['pc'],e['address'],e['value']]
        for e in events if e['kind'] in ('read','write','completed-acquire') and e['address']!=e['pc']]
    beats=lambda rows:[(kind,pc,a+i,v)for kind,pc,a,data in rows for i,v in enumerate(bytes.fromhex(data))]
    assert beats(native)==beats(effects),'all ordered access bytes'
    calls=[e for e in events if e['kind']=='io-map-target-call']
    wrapper=next(e for e in calls if e['pc']==B+0x8829c)
    reserve=next(e for e in calls if e['pc']==B+0x87de4)
    allocation=next(e for e in calls if e['pc']==B+0x87334)
    fallback=next(e for e in calls if e['pc']==B+0x8d558)
    assert reserve['arguments']==[0,2,0,9,3,1]
    assert allocation['arguments'][:3]==[9,1,0]
    assert fallback['arguments'][0]==0x284000
    lib_path=out/'readable.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(lib_path),
        str(Path(__file__).with_name('io_map.c')),str(Path(__file__).with_name('allocator.c'))],check=True)
    lib=C.CDLL(str(lib_path));lib.sptm_boot_io_map.argtypes=[C.POINTER(IOServices),U,U,C.c_uint32,C.c_uint32,C.POINTER(IOResult)]
    lib.sptm_boot_io_reserve_prefix.argtypes=[C.POINTER(AllocServices),U,C.POINTER(U),C.POINTER(AllocResult)]
    ram,readable=model(lib,before,wrapper['arguments'])
    assert readable['result']==1
    assert readable['calls'][0]['arguments']==reserve['arguments']
    assert readable['unresolved'][0]['x0']=='0x284000'
    # Raw execution also retains diagnostic and signed call frames. Compare C
    # persistent bytes outside the exact live stack interval of this stop.
    lo=p.state['sp']-B;hi=initial['sp']-B
    assert 0<=lo<hi<=len(raw)
    assert raw[:lo]==bytes(ram[:lo]) and raw[hi:]==bytes(ram[hi:]),'C persistent RAM outside live stack'
    assert identities==(id(p.state),id(p.backing),id(p.memory),id(p.domain),id(p.finite))
    assert p.backing.integer(B+0xa5408)==0 and p.backing.integer(B+0xa7e38,4)==0
    assert p.backing.integer(B+0x5920c,4)==1
    (out/'continued.ram.bin').write_bytes(p.backing.data)
    checkpoint=dict(frame=dict(p.state,q=[q.hex() for q in p.state['q']]),
        ram=dict(base=hex(B),path='continued.ram.bin'),stack_banks=p.bank_arch.stack_context,
        execution_context=p.context,fetch_token=p.token,finite_context=p.finite.context,
        finite_entries=p.finite.entries,finite_accesses=p.finite.accesses,finite_requests=p.finite.requests,
        pipeline=arch.pipeline_arch.pipeline,maintenance=dict(window=arch.window,unmap_window=arch.unmap_window,
            local_epoch=arch.local_epoch,last_dsb=arch.last_dsb,completed_requests=arch.completed_requests),
        active_pac_frames=[dict(entry=hex(pc),depth=len(signers),signing_events=[s.events for s in signers])
            for pc,signers in arch.local_signers.items() if signers],
        explicit_inputs=[],parent_checkpoint=str(a.checkpoint),next_boundary='947d4 diagnostic formatter')
    (out/'continued.json').write_text(json.dumps(checkpoint,indent=2)+'\n')
    report=dict(result='PASS',new_cases=1,uid=os.getuid(),stop=stop,source_words=len(WORDS),
        parent_checkpoint=str(a.checkpoint),explicit_inputs=[],calls=calls,readable=readable,
        raw_instructions=len(visited),complete_raw_frame_ram_ordered_bytes_equal=True,
        c_persistent_memory_equal=True,stack_interval=[hex(B+lo),hex(B+hi)],
        existing_state=dict(cursor='0',pool0_first=32,pool0_used=1,record_count=0,flags='0x342'),
        reason='VA0 root slot absent; table allocation9/1/pool0 needs PA284000; region lookup misses and record_count0 diagnoses',
        next='947d4 local diagnostic formatter; preserve missing boot mapping cursor/pool inventory')
    (out/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    (out/'raw-effects.json').write_text(json.dumps(effects)+'\n')
    (out/'source-receipt.json').write_text(json.dumps(dict(spans=SPANS,words=[
        [hex(B+pc),word.to_bytes(4,'little').hex(),text]for pc,(word,text)in sorted(WORDS.items())]),indent=2)+'\n')
    print(json.dumps(dict(result='PASS',new_cases=1,words=len(WORDS),instructions=len(visited),stop=stop,output=str(out))))


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--artifact-root',type=Path,required=True)
    p.add_argument('--checkpoint',type=Path,default=ROOT/'runs/sptm-record-table/20261210T075926.213445Z/continued.json')
    a=p.parse_args();out=ROOT/'runs/sptm-io-map'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ');out.mkdir(parents=True)
    try:run(a,out)
    except BaseException:(out/'failure.txt').write_text(traceback.format_exc());raise
