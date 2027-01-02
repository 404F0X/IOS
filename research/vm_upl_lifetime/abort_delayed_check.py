"""Continue the saved final-page work flush into its real callee, without inputs."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ane_ap_notify'))
from driver_shared_resource import B,KC,STACK,SP,original,encode
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from mmu_runtime_callbacks_check import load,save
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed
from mmu_runtime_device_chain_check import plain
from mmu_runtime_environment_check import Invoke
from abort_finish_check import Result as FinishResult
from delayed_work_check import Result as DelayedResult
from abort_range_check import memory
class Result(C.Structure):
    _fields_=[('caller',FinishResult),('delayed',DelayedResult)]+[(n,U)for n in 'reads writes actions'.split()]+[('delayed_entered',C.c_uint)]

def reference(lib,c):
    cells=memory(c['blocks']);accesses=[];strict=[];errors=[]
    @Read
    def read(_,pc,a,n,out):
        if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
        data=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(data,'little');accesses.append(['r',pc,a,n,data.hex()]);return 1
    @Write
    def write(_,pc,a,n,v):
        if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
        data=v.to_bytes(n,'little');cells.update(enumerate(data,a));accesses.append(['w',pc,a,n,data.hex()]);return 1
    @Action
    def action(_,kind,pc,operand,out):
        if(kind,pc,operand)!=(8,B+0x81109b0,0xd538d093):errors.append([kind,pc,operand])
        strict.append([3,pc,operand,0]);return 0
    @Invoke
    def invoke(_,ptr,out):errors.append(['unexpected unresolved helper',plain(ptr.contents)]);return 0
    bus=Bus(None,read,read,write,action);r=Result()
    status=lib.upl_abort_delayed_reference(C.byref(bus),(U*31)(*c['registers']),c['sp'],invoke,None,C.byref(r))
    return dict(status=status,result=plain(r),accesses=accesses,strict=strict,errors=errors,
        blocks=[dict(address=p['address'],data=bytes(cells[p['address']+j]for j in range(len(bytes.fromhex(p['data'])))).hex())for p in c['blocks']])

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parent',type=Path,default=Path('../../upl-abort-finish'))
    p.add_argument('--output',type=Path,default=Path('../../upl-abort-finish/delayed'))
    p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True);name='page-queued-final-flush'
    c=copy.deepcopy(next(c for c in load(a.parent/'inputs.json.gz')if c['name']==name))
    parent=load(a.parent/(name+'-target.json.gz'));assert parent['stop']==B+0x811097c
    k=KC(a.kernel);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);words={};decoded={}
    for pc in range(B+0x811097c,B+0x8110e08,4):
        raw=k.word(pc)[0];i=next(cs.disasm(raw,pc));words[pc]=raw;decoded[pc]=(i.mnemonic,i.op_str)
    if not(a.output/'source.json').exists():
        save(a.output/'experiment.json',dict(hypothesis='final-page delayed-work record is consumed by the real full callee on the same Bus',
            expected='original suffix and composed C preserve bytes/ordered accesses and stop on missing current AP thread',
            new_inputs=0,old_prefix_replayed=0,successful_callee_services=0))
        save(a.output/'source.json',dict(parent=str(a.parent/(name+'-target.json.gz')),reused_prefix_words=parent['instructions'],
            words=[[pc,raw.hex(),*decoded[pc]]for pc,raw in words.items()],binding='21G93/10063.142.1~1; existing function811097C',
            public_source='XNU10063.141.1 vm_resident.c:6736-6892',private_stack='STACK..original incoming abort SP'))
        compressed(a.output/'input.json.gz',c)
    if not(a.output/'suffix-callee-frame-target.json.gz').exists():
        frame=parent['frame'];assert frame['pc']==parent['stop'];raw=copy.deepcopy(c)
        raw.update(entry=frame['pc'],registers=frame['x'],sp=frame['sp'],initial_nzcv=frame['nzcv']<<28,initial_q=frame['q'],
            boundaries=[],blocks=[dict(address=p['address'],data=bytes.fromhex(p['data']))for p in parent['blocks']])
        compressed(a.output/'suffix-callee-frame-input.json.gz',encode(raw))
        compressed(a.output/'suffix-callee-frame-target.json.gz',original(raw,words,decoded))
    suffix=load(a.output/'suffix-callee-frame-target.json.gz')
    unit=Path(__file__).with_name('abort_delayed.c');library=a.output/'reference.so'
    units=[unit]+[unit.with_name(name+'.c')for name in('abort_finish','abort_range','error_completion','delayed_work')]
    build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*map(str,units),'-o',str(library)],capture_output=True,text=True)
    (a.output/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
    lib=C.CDLL(str(library.resolve()));lib.upl_abort_delayed_reference.argtypes=[C.POINTER(Bus),C.POINTER(U),U,Invoke,C.c_void_p,C.POINTER(Result)]
    path=a.output/'C.json.gz'
    if not path.exists():compressed(path,reference(lib,c))
    got=load(path);r=got['result'];d=r['delayed'];assert not got['errors'],got['errors']
    assert r['delayed_entered']and(got['status'],d['stop'])==(suffix['status'],suffix['stop'])
    assert got['strict']==suffix['strict']
    def private(a):return STACK<=a<SP
    gm,tm=memory(got['blocks']),memory(suffix['blocks'])
    assert all(v==tm[a]for a,v in gm.items()if not private(a)),'complete nonprivate RAM'
    accesses=parent['accesses']+suffix['accesses']
    assert [row for row in got['accesses']if not private(row[2])]==[row for row in accesses if not private(row[2])],'ordered accesses'
    retired=suffix['instructions']-(suffix['status']in(1,2,3))
    result=dict(status='PASS_REAL_FINAL_PAGE_FLUSH_TO_DELAYED_THREAD_DEPENDENCY',new_original_retired_words=retired,
        new_original_fetches=suffix['instructions'],reused_prefix_words=parent['instructions'],
        bound_retired_words=parent['instructions']+retired,old_prefix_replayed=0,new_inputs=0,
        stop=hex(d['stop']),missing=hex(d['missing']),ordered_nonprivate_accesses=sum(not private(row[2])for row in accesses))
    save(a.output/'checks.json',result);print(result)
if __name__=='__main__':main()
