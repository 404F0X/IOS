"""New real abort dependency and per-page ABIs; old cluster prefix stays cached."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ane_ap_notify'))
from driver_shared_resource import B,KC,STACK,SP,RETURN,original,encode
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from mmu_runtime_callbacks_check import load,save
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed
from mmu_runtime_device_chain_check import plain
from mmu_runtime_environment_check import Call,Invoke
from error_completion_check import Result as ErrorResult,UPL,CTX

PAGE,WORK,EMPTY=[B+x for x in(0x15700000,0x15710000,0x15720000)]
NEXT=B+0x810003c
class Result(C.Structure):
    _fields_=[('pending',Call)]+[(n,U)for n in
        'value stop missing width reads writes actions upl page work offset work_count mask'.split()]+[
        ('status',C.c_uint),('returned',C.c_uint),('reached_boundary',C.c_uint)]
class Combined(C.Structure):
    _fields_=[('caller',ErrorResult),('abort',Result)]+[(n,U)for n in 'reads writes actions'.split()]+[
        ('abort_entered',C.c_uint)]

def put(c,a,v,n=8):
    p=next(p for p in c['blocks']if p['address']<=a and a+n<=p['address']+len(bytes.fromhex(p['data'])))
    data=bytearray.fromhex(p['data']);off=a-p['address'];data[off:off+n]=(v&((1<<(n*8))-1)).to_bytes(n,'little');p['data']=data.hex()
def add(c,a,n):c['blocks'].append(dict(address=a,data=(bytes([0xcc])*n).hex()))
def memory(blocks):return {p['address']+j:v for p in blocks for j,v in enumerate(bytes.fromhex(p['data']))}
def cases(parent):
    inputs=load(parent/'inputs.json.gz');out=[]
    for name,base,flags,limit in[
        ('linked-wired-converts-commit','cached-write',0x200,None),
        ('linked-wired-dump-keeps-abort','ordinary-read',0x200,None),
        ('linked-ordinary-missing-limit','cached-write',0,None),
        ('linked-ordinary-real-work-call','cached-write',0,32)]:
        c=copy.deepcopy(next(c for c in inputs if c['name']==base));c.update(name=name,mode='linked',parent=base)
        put(c,UPL+0x18,flags,4)
        if limit is not None:add(c,B+0xab35440,4);put(c,B+0xab35440,limit,4)
        out.append(c)
    for name,empty in [('null-UPL-returns-invalid-argument',EMPTY),('missing-empty-output',EMPTY+0x1000)]:
        c=dict(name=name,mode='prefix',entry=B+0x80ffd54,sp=SP,registers=[0]*30+[RETURN],blocks=[],boundaries=[])
        add(c,STACK,0x2000);add(c,EMPTY,4);c['registers'][4]=empty;out.append(c)
    settings=[
        ('absent-free',0x400,0,0,0,2),('absent-restart',0x400,1,0,0,2),
        ('absent-unavailable',0x400,2,0,0,2),('absent-error',0x400,4,0,0,2),
        ('absent-restart-priority',0x400,7,0,0,2),
        ('absent-clustered-unneeded',0x420,4,0,0,2),('absent-clustered-needed',0x420,4,1,0,2),
        ('absent-overwriting-unwire',0x8400,4,0,0,2),
        ('absent-reaches-delayed-work',0x400,4,0,0,1),
        ('ordinary-pageable',1,0,0,0,2),('ordinary-overwriting-busy',0xa201,0,0,0,2),
        ('ordinary-reference',1,0x80,0,0,2),('ordinary-nonpageable',1,0,0,0,2),
        ('ordinary-unblock-waiter',3,0,0,0x400,2),('ordinary-dump-missing-inventory',0x8001,0x10,0,0,2),
        ('no-page',0,0,0,0,2),('kernel-object-page',0,0,0,0x2000,2),
        ('missing-page-state',0,0,0,0,2)]
    for name,pf,error,needed,flags,limit in settings:
        c=dict(name=name,mode='page',entry=B+0x81000f0,sp=SP,registers=[0]*30+[RETURN],blocks=[],boundaries=[NEXT])
        add(c,STACK,0x2000);add(c,UPL,0x90);add(c,PAGE,0x2c if name=='missing-page-state'else 0x34)
        add(c,WORK,0x40);add(c,B+0xab81800,0x10)
        put(c,UPL+0x18,flags,4);put(c,WORK+8,0,4);put(c,PAGE+0x26,2,2)
        if name!='missing-page-state':put(c,PAGE+0x2c,pf,4)
        put(c,B+0xab81802,0 if name=='ordinary-nonpageable'else 1,1)
        put(c,SP+0x50,WORK);put(c,SP+0x58,limit,4);put(c,SP+0x5c,error,4)
        r=c['registers'];r[19]=0x4000;r[20]=WORK;r[21]=B+0x15730000;r[22]=0x10000
        r[23]=needed;r[24]=0;r[25]=UPL;r[26]=0;r[27]=0 if name=='no-page'else PAGE;r[28]=r[21]
        out.append(c)
    return out

def target(c,words,decoded,parent,output):
    if c['mode']!='linked':
        raw=copy.deepcopy(c)
        for p in raw['blocks']:p['data']=bytes.fromhex(p['data'])
        return original(raw,words,decoded)
    before=next(row for row in load(parent/'inputs.json.gz')if row['name']==c['parent'])
    prefix=load(parent/(c['parent']+'-target.json.gz'))
    assert prefix['stop']==B+0x80ffd54
    initial=memory(before['blocks']);changed={a:v for a,v in memory(c['blocks']).items()if initial.get(a)!=v}
    reads={a+j for op,pc,a,n,data in prefix['accesses']if op=='r'for j in range(n)}
    assert not set(changed)&reads,'modified input was consumed by cached prefix'
    save(output/(c['name']+'-prefix-proof.json'),dict(parent=c['parent'],changed_initial_bytes=len(changed),
        reused_original_words=prefix['instructions'],successful_read_overlap=0,old_prefix_replayed=False))
    cells=memory(prefix['blocks']);cells.update(changed)
    raw=copy.deepcopy(c);raw.update(entry=prefix['frame']['pc'],registers=prefix['frame']['x'],
        sp=prefix['frame']['sp'],initial_nzcv=prefix['frame']['nzcv']<<28,initial_q=prefix['frame']['q'],boundaries=[])
    raw['blocks']=[dict(address=p['address'],data=bytes(cells[p['address']+j]for j in range(len(bytes.fromhex(p['data'])))))for p in c['blocks']]
    compressed(output/(c['name']+'-suffix-input.json.gz'),encode(raw))
    suffix=original(raw,words,decoded);compressed(output/(c['name']+'-suffix-target.json.gz'),suffix)
    return dict(suffix,instructions=prefix['instructions']+suffix['instructions'],
        newly_executed_words=suffix['instructions'],reused_prefix_words=prefix['instructions'],
        trace=prefix['trace']+suffix['trace'],accesses=prefix['accesses']+suffix['accesses'],
        events=prefix['events']+suffix['events'])

def reference(lib,c):
    cells=memory(c['blocks']);accesses=[];strict=[];calls=[];errors=[]
    @Read
    def read(_,pc,a,n,out):
        if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
        data=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(data,'little');accesses.append(['r',pc,a,n,data.hex()]);return 1
    @Write
    def write(_,pc,a,n,v):
        if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
        data=v.to_bytes(n,'little');cells.update(enumerate(data,a));accesses.append(['w',pc,a,n,data.hex()]);return 1
    @Action
    def action(_,kind,pc,operand,out):errors.append([kind,pc,operand]);return 0
    @Invoke
    def invoke(_,ptr,result):
        call=ptr.contents;calls.append(plain(call));r=result.contents
        r.status=4;r.stop=call.target;r.missing=call.target;r.width=0;r.returned=0
        strict.append([4,call.target,call.target,0]);return 0
    bus=Bus(None,read,read,write,action);registers=(U*31)(*c['registers'])
    if c['mode']=='linked':
        outer=Combined();status=lib.upl_error_abort_reference(C.byref(bus),registers,c['sp'],invoke,None,C.byref(outer));r=outer.abort
        extra=dict(combined=plain(outer));assert outer.abort_entered
    else:
        r=Result();status=lib.upl_abort_range_reference(C.byref(bus),c['entry'],registers,c['sp'],invoke,None,C.byref(r));extra={}
    return dict(status=status,result=plain(r),errors=errors,strict=strict,accesses=accesses,calls=calls,**extra,
        blocks=[dict(address=p['address'],data=bytes(cells[p['address']+j]for j in range(len(bytes.fromhex(p['data'])))).hex())for p in c['blocks']])

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
    p.add_argument('--parent',type=Path,default=Path('../../upl-error-completion'))
    p.add_argument('--output',type=Path,default=Path('../../upl-abort-range'))
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True)
    k=KC(a.kernel);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);words={};decoded={}
    windows=[(0x818f320,0x818f9b4),(0x80ffd54,0x80ffe00),(0x8100588,0x81005ac),(0x81000f0,0x81003bc)]
    for lo,hi in windows:
        for pc in range(B+lo,B+hi,4):
            raw=k.word(pc)[0];i=next(cs.disasm(raw,pc));words[pc]=raw;decoded[pc]=(i.mnemonic,i.op_str)
    if not(a.output/'inputs.json.gz').exists():
        save(a.output/'experiment.json',dict(hypothesis='real UPL error caller enters abort on the same Bus; abort page policy mutates real page bits and queues work with exact source priority',
            expected='original words and independent C agree on bytes, ordered accesses, outgoing ABI and preserved strict dependencies',
            old_prefix_replay=0,successful_callee_services=0,native_page_inventory_supplied=False))
        save(a.output/'source.json',dict(build='21G93',target_version='10063.142.1~1',windows=windows,
            public_source='xnu-10063.141.1/osfmk/vm/vm_pageout.c:8330-8730',
            words=[[pc,raw.hex(),*decoded[pc]]for pc,raw in words.items()],
            caller='prior cluster_iodone exact panic-string/function-start binding',
            private_stack='full-entry raw retains saves; C ABI comparison excludes addresses STACK..incoming SP',
            return_PAC='opaque caller-return function ABI, no native PAC key claim'))
        compressed(a.output/'inputs.json.gz',cases(a.parent))
    inputs=load(a.output/'inputs.json.gz')
    for c in inputs:
        path=a.output/(c['name']+'-target.json.gz')
        if not path.exists():compressed(path,target(c,words,decoded,a.parent,a.output))
    unit=Path(__file__).with_name('abort_range.c');library=a.output/'reference.so'
    build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(unit),str(unit.with_name('error_completion.c')),'-o',str(library)],capture_output=True,text=True)
    (a.output/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
    lib=C.CDLL(str(library.resolve()))
    lib.upl_abort_range_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,Invoke,C.c_void_p,C.POINTER(Result)]
    lib.upl_error_abort_reference.argtypes=[C.POINTER(Bus),C.POINTER(U),U,Invoke,C.c_void_p,C.POINTER(Combined)]
    rows=[]
    for c in inputs:
        name=c['name'];path=a.output/(name+'-C.json.gz')
        if not path.exists():compressed(path,reference(lib,c))
        got=load(path);t=load(a.output/(name+'-target.json.gz'));r=got['result'];assert not got['errors']
        boundary=t['stop']==NEXT
        assert(got['status'],r['stop'])==(0 if boundary else t['status'],t['stop']),(name,'stop',r,t['stop'])
        assert bool(r['reached_boundary'])==boundary
        if not boundary:
            strict=[]
            for fault in t['strict']:
                if strict and fault==strict[-1]:
                    assert fault[0]==2 and t['strict_before_frame']['pc']==fault[1]
                else:strict.append(fault)
            if strict!=t['strict']:
                save(a.output/(name+'-fault-hook-receipt.json'),dict(original=t['strict'],
                    one_instruction_faults=strict,retired_between_duplicate_hooks=0,
                    reason='same faulting STR receives both write and unmapped hooks; original bytes/Frame preserved'))
            assert got['strict']==strict,(name,'strict',got['strict'],t['strict'])
        def private(a):return c['mode']!='page'and STACK<=a<SP
        def beats(rows):return [r for r in rows if not private(r[2])]
        assert beats(got['accesses'])==beats(t['accesses']),(name,'ordered accesses',beats(got['accesses']),beats(t['accesses']))
        gm,tm=memory(got['blocks']),memory(t['blocks'])
        assert all(v==tm[a]for a,v in gm.items()if not private(a)),(name,'all declared nonprivate RAM')
        if r['pending']['target']:
            call=r['pending'];pending=t['pending'][-1];last=t['trace'][-1]
            tail=decoded[last][0]=='b'and int(decoded[last][1].lstrip('#'),16)==pending['target']
            expected_pc=last if tail else pending['pc']
            assert(call['pc'],call['target'],call['return_pc'])==(expected_pc,pending['target'],pending['return_pc']),(name,'pending')
            for j in range(8):
                if call['defined_argument_mask']&(1<<j):assert call['arguments'][j]==t['frame']['x'][j],(name,'arg',j)
        if r['returned']:assert r['value']==t['frame']['x'][0]
        if boundary:
            assert(r['offset'],r['work'],r['work_count'])==tuple(t['frame']['x'][j]for j in(19,20,26)),(name,'page context')
        retired=t['instructions']-(t['status']in(1,2))
        rows.append(dict(name=name,status='PASS',bound_words=retired,new_words=t.get('newly_executed_words',t['instructions'])-(t['status']in(1,2)),
            stop=hex(t['stop']),accesses=len(beats(t['accesses'])),page_boundary=boundary,returned=bool(r['returned'])))
    report=dict(status='PASS_UPL_ERROR_ABORT_AND_PAGE_POLICY',cases=len(rows),rows=rows,
        bound_original_words=sum(r['bound_words']for r in rows),new_original_words=sum(r['new_words']for r in rows),
        old_prefix_replayed=0,successful_callee_services=0)
    save(a.output/'checks.json',report);print(report)
if __name__=='__main__':main()
