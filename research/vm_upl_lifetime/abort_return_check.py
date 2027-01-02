"""Target post-object-unlock UPL cleanup: real mutex CAS, vector handoff and return."""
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
from abort_range_check import UPL,EMPTY,WORK,add,put,memory
THREAD,VECTOR,CTX=[B+x for x in (0x15800000,0x15810000,0x15820000)]
TOKEN=0x2350
class Result(C.Structure):
    _fields_=[('pending',Call)]+[(n,U)for n in 'value stop missing width reads writes upl vector thread lock_word work'.split()]+[
        ('status',C.c_uint),('returned',C.c_uint),('reached_vector_loop',C.c_uint)]
def cases():
    specs=[('ordinary-fast',0x810050c),('ordinary-slow',0x810050c),('ordinary-context-free',0x810050c),
        ('vector-not-empty',0x810050c),('vector-nonboolean-empty',0x810050c),('vector-empty-handoff',0x810050c),
        ('vector-missing-empty',0x810050c),('missing-thread',0x810050c),('missing-lock',0x810050c),
        ('early-vector-failure',0x810054c),('early-vector-success',0x81005d4),
        ('range-error-ordinary',0x8100608),('range-error-vector',0x8100608),
        ('range-error-slow',0x8100608),('post-unlock-error-return',0x810056c)]
    out=[]
    for name,entry in specs:
        c=dict(name=name,entry=B+entry,registers=[0]*30+[RETURN],sp=SP,blocks=[],boundaries=[B+0x80ffeac],
            profile=1,scope='explicit post-object-unlock caller interior ABI; current thread, held lock and work context are inputs, not native initialization')
        for a,n in [(STACK,0x2000),(UPL,8 if name=='missing-lock'else 0x90),(EMPTY,4),(THREAD,0x4a4),(VECTOR,0x90),(CTX,0x208)]:add(c,a,n)
        vector=name.startswith('vector-')or name=='range-error-vector'
        c['registers'][19]=7;c['registers'][21]=VECTOR;c['registers'][22]=int(vector)
        c['registers'][23]=EMPTY;c['registers'][25]=UPL
        for off,value in [(0x18,CTX if name=='ordinary-context-free'else 0),(0x20,THREAD),(0x28,VECTOR),(0x50,CTX)]:put(c,SP+off,value)
        for off,value in [(0x3c,int(vector)),(0x40,0x4000),(0x44,0x8000),(0x48,0xc000),(0x5c,0x10)]:put(c,SP+off,value,4)
        for off in range(0x70,0xd0,8):put(c,SP+off,RETURN if off==0xc8 else 0x220000+off)
        put(c,THREAD+0x4a0,TOKEN,4);put(c,VECTOR+8,TOKEN,4)
        if name!='missing-lock':put(c,UPL+8,TOKEN|1 if name in ('ordinary-slow','range-error-slow')else TOKEN,4)
        put(c,EMPTY,1 if name=='vector-empty-handoff'else 2 if name=='vector-nonboolean-empty'else 0,4)
        put(c,CTX+0x200,THREAD)
        if name=='vector-missing-empty':c['registers'][23]=EMPTY+0x1000
        if name=='missing-thread':put(c,SP+0x20,THREAD+0x1000)
        out.append(c)
    return out

def reference(lib,c,profile=None):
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
    def invoke(_,ptr,out):
        c=ptr.contents;calls.append(plain(c));r=out.contents;r.status=4;r.stop=c.target;r.missing=c.target;r.returned=0
        strict.append([4,c.target,c.target,0]);return 0
    bus=Bus(None,read,read,write,action);r=Result()
    status=lib.upl_abort_return_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['sp'],c['profile']if profile is None else profile,invoke,None,C.byref(r))
    if status and not strict:strict.append([status,r.stop,r.missing,r.width])
    return dict(status=status,result=plain(r),accesses=accesses,strict=strict,calls=calls,errors=errors,
        blocks=[dict(address=p['address'],data=bytes(cells[p['address']+j]for j in range(len(bytes.fromhex(p['data'])))).hex())for p in c['blocks']])

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
    p.add_argument('--output',type=Path,default=Path('../../upl-abort-return'));p.add_argument('--c-revision',default='C-cas-writeback');p.add_argument('--reuse-passing',default='C')
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True)
    k=KC(a.kernel);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);words={};decoded={}
    for pc in range(B+0x810050c,B+0x810065c,4):
        raw=k.word(pc)[0];i=next(cs.disasm(raw,pc));words[pc]=raw;decoded[pc]=(i.mnemonic,i.op_str)
    if not(a.output/'inputs.json.gz').exists():
        save(a.output/'experiment.json',dict(hypothesis='actual UPL post-object-unlock state performs mutex release and context cleanup, preserving vector loop and real allocator dependencies',
            expected='original words and independent C agree on all RAM, ordered reads/writes, return result or precise pending ABI',
            prior_inputs_replayed=0,native_thread_added=False,successful_callee_services=0,
            CAS='explicit serialized single-PE interior ABI, no concurrent/native ownership inference'))
        save(a.output/'source.json',dict(build='21G93',target='10063.142.1~1',public_source='XNU10063.141.1 vm_pageout.c:8695-8726;5706-5713',
            words=[[pc,raw.hex(),*decoded[pc]]for pc,raw in words.items()],return_PAC='opaque caller return ABI; no native PAC key'))
        compressed(a.output/'inputs.json.gz',cases())
    inputs=load(a.output/'inputs.json.gz')
    for c in inputs:
        path=a.output/(c['name']+'-target.json.gz')
        if not path.exists():
            raw=copy.deepcopy(c);raw['unicorn_cpu_model']=3 # explicit UC_CPU_ARM64_MAX oracle backend for LSE CASL
            compressed(a.output/(c['name']+'-oracle-input.json.gz'),raw)
            for block in raw['blocks']:block['data']=bytes.fromhex(block['data'])
            compressed(path,original(raw,words,decoded))
    unit=Path(__file__).with_name('abort_return.c');library=a.output/('reference-'+a.c_revision+'.so')
    build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(unit),'-o',str(library)],capture_output=True,text=True)
    (a.output/('build-'+a.c_revision+'.log')).write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
    lib=C.CDLL(str(library.resolve()));lib.upl_abort_return_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
    reused={}
    if a.reuse_passing and(a.output/('checks-'+a.reuse_passing+'.json')).exists():
        previous=load(a.output/('checks-'+a.reuse_passing+'.json'))
        reused={row['name']:a.output/(row['name']+'-'+a.reuse_passing+'.json.gz')for row in previous['rows']if row['status']=='PASS'}
        save(a.output/('reuse-'+a.c_revision+'.json'),dict(reason='only failed-CAS writeback changed; the thirteen unchanged branch outputs are reused',
            reused_C_cases=sorted(reused),original_inputs_replayed=0))
    def cpath(c):return reused.get(c['name'],a.output/(c['name']+'-'+a.c_revision+'.json.gz'))
    for c in inputs:
        path=cpath(c)
        if not path.exists():compressed(path,reference(lib,c))
    rows=[];failures=[]
    for c in inputs:
        name=c['name'];t=load(a.output/(name+'-target.json.gz'));g=load(cpath(c));r=g['result']
        errors=[]
        if(g['status'],r['stop'])!=(t['status'],t['stop']):errors.append(['stop',g['status'],r['stop'],t['status'],t['stop']])
        if g['strict']!=t['strict']:errors.append(['strict',g['strict'],t['strict']])
        if g['blocks']!=t['blocks']:errors.append(['complete RAM'])
        if g['accesses']!=t['accesses']:errors.append(['ordered accesses',g['accesses'],t['accesses']])
        if r['returned']:
            if t['frame']['x'][0]!=r['value']or t['frame']['sp']!=SP+0xd0:errors.append(['return ABI'])
        if r['pending']['target']:
            call=r['pending'];pending=t['pending'][-1]
            if(call['pc'],call['target'],call['return_pc'])!=(pending['pc'],pending['target'],pending['return_pc']):errors.append(['pending callsite'])
            for j in range(8):
                if call['defined_argument_mask']&(1<<j)and call['arguments'][j]!=t['frame']['x'][j]:errors.append(['argument',j])
        if g['errors']:errors.append(['unsupported actions',g['errors']])
        if errors:failures.append(dict(name=name,errors=errors))
        rows.append(dict(name=name,status='FAIL'if errors else'PASS',original_retired_words=t['instructions']-(t['status']in(1,2,3)),
            returned=r['returned'],value=r['value'],stop=hex(t['stop']),ordered_accesses=len(t['accesses'])))
    old_guard=a.output/('strict-atomic-guard-'+(a.reuse_passing or a.c_revision)+'.json.gz')
    guard=load(old_guard)if old_guard.exists()else reference(lib,inputs[0],profile=0)
    assert(guard['status'],guard['result']['stop'],guard['result']['missing'])==(3,B+0x81005c0,0x88a2fd1f)
    assert not any(row[0]=='w'for row in guard['accesses'])
    guardpath=a.output/('strict-atomic-guard-'+a.c_revision+'.json.gz')
    if not guardpath.exists():compressed(guardpath,guard)
    result=dict(status='FAIL'if failures else'PASS_UPL_POST_OBJECT_UNLOCK_CONTEXT_AND_RETURN',cases=len(rows),rows=rows,failures=failures,
        new_original_retired_words=sum(row['original_retired_words']for row in rows),old_inputs_replayed=0,
        successful_callee_services=0,native_thread_or_lock_producer=False,CAS_profile='serialized single-PE explicit interior ABI')
    save(a.output/('checks-'+a.c_revision+'.json'),result)
    if not failures:save(a.output/'checks.json',result)
    print({k:v for k,v in result.items()if k not in('rows','failures')});print('failures',[(row['name'],[e[0]for e in row['errors']])for row in failures])
    assert not failures,'see checks-'+a.c_revision+'.json; original/C preserved'
if __name__=='__main__':main()
