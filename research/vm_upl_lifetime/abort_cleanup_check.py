"""Same-Bus UPL occupancy -> object unlock(s) -> UPL cleanup, with no new inputs."""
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
from abort_range_check import memory
from abort_return_check import Result as ReturnResult
from object_unlock_check import Result as ObjectsResult
class Result(C.Structure):
    _fields_=[('objects',ObjectsResult),('finish',ReturnResult)]+[(n,U)for n in 'reads writes actions'.split()]+[('finish_entered',C.c_uint)]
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
    def invoke(_,ptr,out):errors.append(['unhandled real dependency',plain(ptr.contents)]);return 0
    bus=Bus(None,read,read,write,action);r=Result()
    status=lib.upl_abort_cleanup_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['sp'],1,invoke,None,C.byref(r))
    return dict(status=status,result=plain(r),accesses=accesses,strict=strict,errors=errors,
        blocks=[dict(address=p['address'],data=bytes(cells[p['address']+j]for j in range(len(bytes.fromhex(p['data'])))).hex())for p in c['blocks']])
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--parent',type=Path,default=Path('../../upl-object-unlock'))
    p.add_argument('--output',type=Path,default=Path('../../upl-abort-return/combined'))
    p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True)
    names=['software-shared-two-to-caller','software-dual-exclusive-shared-to-caller']
    inputs=[c for c in load(a.parent/'inputs.json.gz')if c['name']in names]
    if not(a.output/'experiment.json').exists():
        save(a.output/'experiment.json',dict(hypothesis='actual VM object unlock returns into real UPL mutex cleanup using the same current Bus',
            expected='full composed C agrees on nonprivate RAM/accesses and stops at real unknown saved-thread read',
            new_inputs=0,old_prefix_replayed=0,successful_callee_services=0))
        compressed(a.output/'inputs.json.gz',inputs)
    k=KC(a.kernel);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);words={};decoded={}
    for pc in range(B+0x810050c,B+0x810065c,4):
        raw=k.word(pc)[0];i=next(cs.disasm(raw,pc));words[pc]=raw;decoded[pc]=(i.mnemonic,i.op_str)
    for c in inputs:
        path=a.output/(c['name']+'-target.json.gz')
        if not path.exists():
            previous=load(a.parent/(c['name']+'-suffix-target.json.gz'));f=previous['frame'];assert f['pc']==B+0x810050c
            raw=dict(c,entry=f['pc'],registers=f['x'],sp=f['sp'],initial_nzcv=f['nzcv']<<28,initial_q=f['q'],unicorn_cpu_model=3,
                blocks=[dict(address=p['address'],data=bytes.fromhex(p['data']))for p in previous['blocks']],boundaries=[B+0x80ffeac])
            compressed(a.output/(c['name']+'-suffix-input.json.gz'),encode(raw));compressed(path,original(raw,words,decoded))
    unit=Path(__file__).with_name('abort_cleanup.c');library=a.output/'reference.so'
    units=[unit]+[unit.with_name(n+'.c')for n in ('abort_return','object_unlock','abort_finish','abort_range','error_completion')]
    build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*map(str,units),'-o',str(library)],capture_output=True,text=True)
    (a.output/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
    lib=C.CDLL(str(library.resolve()));lib.upl_abort_cleanup_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
    rows=[]
    for c in inputs:
        name=c['name'];path=a.output/(name+'-C.json.gz')
        if not path.exists():compressed(path,reference(lib,c))
        g=load(path);t=load(a.output/(name+'-target.json.gz'));old=load(a.parent/(name+'-target.json.gz'));r=g['result'];f=r['finish']
        assert not g['errors'],g['errors'];assert r['finish_entered']
        assert(g['status'],f['stop'],g['strict'])==(t['status'],t['stop'],t['strict'])
        def private(a):return STACK<=a<SP
        gm,tm=memory(g['blocks']),memory(t['blocks'])
        assert all(tm[a]==v for a,v in gm.items()if not private(a)),'complete nonprivate RAM'
        accesses=old['accesses']+t['accesses']
        assert[row for row in g['accesses']if not private(row[2])]==[row for row in accesses if not private(row[2])],'ordered nonprivate accesses'
        rows.append(dict(name=name,status='PASS',new_original_retired_words=t['instructions']-1,
            saved_prefix_words=old['instructions'],new_inputs=0,stop=hex(t['stop']),missing=hex(f['missing']),
            object_unlock_calls=r['objects']['unlock_calls']))
    result=dict(status='PASS_REAL_OBJECT_UNLOCK_TO_UPL_MUTEX_CLEANUP',rows=rows,
        new_original_retired_words=sum(row['new_original_retired_words']for row in rows),new_inputs=0,old_prefix_replayed=0,
        successful_callee_services=0,native_thread_produced=False)
    save(a.output/'checks.json',result);print(result)
if __name__=='__main__':main()
