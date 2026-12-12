"""Actual page/empty/activity -> collapse -> object unlock -> UPL cleanup."""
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
from abort_range_check import put,memory
from abort_cleanup_check import Result as CleanupResult
from object_collapse_check import Result as CollapseResult
from abort_finish_check import OBJECT
class Result(C.Structure):
    _fields_=[('caller',CleanupResult),('collapse',CollapseResult)]+[(n,U)for n in 'reads writes actions stop missing width collapse_calls'.split()]+[('status',C.c_uint)]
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
    def action(_,kind,pc,operand,out):errors.append([kind,pc,operand]);return 0
    @Invoke
    def invoke(_,ptr,out):errors.append(['unknown dependency',plain(ptr.contents)]);return 0
    bus=Bus(None,read,read,write,action);r=Result()
    status=lib.upl_collapse_cleanup_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['sp'],1,invoke,None,C.byref(r))
    return dict(status=status,result=plain(r),accesses=accesses,strict=strict,errors=errors,
        blocks=[dict(address=p['address'],data=bytes(cells[p['address']+j]for j in range(len(bytes.fromhex(p['data'])))).hex())for p in c['blocks']])
def apply(cells,accesses):
    for op,pc,a,n,data in accesses:
        data=bytes.fromhex(data)
        if op=='r':assert bytes(cells[a+j]for j in range(n))==data,('saved prefix successful read changed',hex(pc),hex(a))
        else:cells.update(enumerate(data,a))
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--page-parent',type=Path,default=Path('../../upl-abort-finish/pageability'))
    p.add_argument('--collapse-parent',type=Path,default=Path('../../upl-object-collapse'))
    p.add_argument('--output',type=Path,default=Path('../../upl-abort-return/collapse-combined'))
    p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True)
    parent_name='page-overwrite-through-empty-with-pageability'
    caller=load(a.page_parent/(parent_name+'-target.json.gz'))
    if not(a.output/'inputs.json.gz').exists():
        c=copy.deepcopy(next(c for c in load(a.page_parent/'inputs.json.gz')if c['name']==parent_name))
        c.update(name='actual-page-to-collapse-counter-missing',kind='retained ABI unchanged',collapse_case='actual-abort-collapse-native-counter-missing')
        software=copy.deepcopy(c);software.update(name='software-null-shadow-lock-two-to-UPL-cleanup',kind='separate explicit counters/NULL-shadow/shared-lock2 software ABI',collapse_case='explicit-no-shadow-return')
        put(software,OBJECT+0x48,0);put(software,OBJECT+0x10,2,4)
        software['blocks'].append(dict(address=B+0xabe9db0,data=bytes(0x38).hex()))
        compressed(a.output/'inputs.json.gz',[c,software])
        save(a.output/'experiment.json',dict(hypothesis='page/activity state feeds actual collapse, and a returning no-shadow collapse reaches real object/UPL unlocking',
            expected='full composed C matches same-Bus saved original effects plus only newly executed continuation',old_prefix_replayed=0,
            native_input_added=False,successful_callee_services=0,software_alternative='NULL shadow, diagnostic storage zero, shared lock2 declared explicitly'))
    inputs=load(a.output/'inputs.json.gz')
    k=KC(a.kernel);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);words={};decoded={}
    for lo,hi in[(0x802e72c,0x802e8ac),(0x81004f4,0x810065c)]:
        for pc in range(B+lo,B+hi,4):
            raw=k.word(pc)[0];i=next(cs.disasm(raw,pc));words[pc]=raw;decoded[pc]=(i.mnemonic,i.op_str)
    for c in inputs:
        path=a.output/(c['name']+'-target.json.gz')
        if path.exists():continue
        collapsed=load(a.collapse_parent/(c['collapse_case']+'-target.json.gz'));cells=memory(c['blocks'])
        apply(cells,caller['accesses']);apply(cells,collapsed['accesses'])
        prefix=caller['accesses']+collapsed['accesses'];prefix_words=caller['instructions']+collapsed['instructions']-(collapsed['status']in(1,2,3))
        save(a.output/(c['name']+'-prefix-proof.json'),dict(every_successful_read_identical=True,actual_effects_applied=True,
            saved_prefix_retired_words=prefix_words,old_prefix_executed=0,caller=parent_name,collapse=c['collapse_case']))
        if c['kind']=='retained ABI unchanged':
            t=dict(collapsed,accesses=prefix,new_original_retired_words=0,saved_prefix_words=prefix_words)
            t['blocks']=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']]
        else:
            f=collapsed['frame'];assert f['pc']==B+0x81004f4
            raw=dict(c,entry=f['pc'],registers=f['x'],sp=f['sp'],initial_nzcv=f['nzcv']<<28,initial_q=f['q'],unicorn_cpu_model=3,
                blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))))for b in c['blocks']],boundaries=[B+0x80ffeac])
            compressed(a.output/(c['name']+'-suffix-input.json.gz'),encode(raw))
            suffix=original(raw,words,decoded);compressed(a.output/(c['name']+'-suffix-target.json.gz'),suffix)
            t=dict(suffix,accesses=prefix+suffix['accesses'],new_original_retired_words=suffix['instructions']-(suffix['status']in(1,2,3)),saved_prefix_words=prefix_words)
        compressed(path,t)
    unit=Path(__file__).with_name('collapse_cleanup.c');library=a.output/'reference.so'
    units=[unit]+[unit.with_name(n+'.c')for n in ('object_collapse','abort_cleanup','abort_return','object_unlock','abort_finish','abort_range','error_completion')]
    build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*map(str,units),'-o',str(library)],capture_output=True,text=True)
    (a.output/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
    lib=C.CDLL(str(library.resolve()));lib.upl_collapse_cleanup_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
    rows=[]
    for c in inputs:
        name=c['name'];path=a.output/(name+'-C.json.gz')
        if not path.exists():compressed(path,reference(lib,c))
        g=load(path);t=load(a.output/(name+'-target.json.gz'));r=g['result'];assert not g['errors'],g['errors']
        assert(g['status'],r['stop'],g['strict'])==(t['status'],t['stop'],t['strict']),(name,'strict')
        gm,tm=memory(g['blocks']),memory(t['blocks']);private=lambda a:STACK<=a<SP
        assert all(tm[a]==v for a,v in gm.items()if not private(a)),(name,'complete nonprivate RAM')
        assert[x for x in g['accesses']if not private(x[2])]==[x for x in t['accesses']if not private(x[2])],(name,'ordered accesses')
        rows.append(dict(name=name,status='PASS',new_original_retired_words=t['new_original_retired_words'],
            saved_prefix_words=t['saved_prefix_words'],collapse_calls=r['collapse_calls'],collapse_returned=r['collapse']['returned'],
            object_unlock_calls=r['caller']['objects']['unlock_calls'],UPL_cleanup_entered=r['caller']['finish_entered'],stop=hex(r['stop']),missing=hex(r['missing'])))
    result=dict(status='PASS_REAL_PAGE_COLLAPSE_AND_UNLOCK_CLEANUP_CHAIN',rows=rows,new_original_retired_words=sum(r['new_original_retired_words']for r in rows),
        old_prefix_replayed=0,native_input_added=False,successful_callee_services=0)
    save(a.output/'checks.json',result);print(result)
if __name__=='__main__':main()
