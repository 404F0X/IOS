"""Post-object-lock UPL state, offset bounds and first-page dependencies."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ane_ap_notify'))
from driver_shared_resource import B,KC,STACK,SP,RETURN,original
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from mmu_runtime_callbacks_check import load,save
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed
from mmu_runtime_device_chain_check import plain
from mmu_runtime_environment_check import Call,Invoke
from abort_range_check import UPL,EMPTY,WORK,add,put,memory
from abort_finish_check import OBJECT,BITMAP
BOUNDARIES=[B+x for x in(0x81003bc,0x81000f0,0x81002a0,0x8100670)]
class Result(C.Structure):
    _fields_=[('pending',Call)]+[(n,U)for n in 'stop missing width reads writes'.split()]+[
        ('registers',U*31),('valid_register_mask',U),('status',C.c_uint),('reached_boundary',C.c_uint)]
def cases():
    specs=[('device-empty-range',0x40,0),('unaligned-zero-span',0x40,0),('blocked-without-waiter',0x440,0),
        ('blocked-waiter-real-wakeup',0x440,0),('kernel-dump-assertion',0x2040,0),
        ('first-page-no-bitmap',0,0x4000),('lite-bit-real-lookup',0x100,0x4000),('lite-absent-bit',0x100,0x4000),
        ('page-info-needed-bit',0x10,0x4000),('shadow-real-page-lookup',0x1000,0x4000)]
    out=[]
    for name,flags,span in specs:
        c=dict(name=name,entry=B+(0x80fffec if name=='kernel-dump-assertion'else 0x80fffa8),
            registers=[0]*30+[RETURN],sp=SP,blocks=[],boundaries=BOUNDARIES,
            scope='explicit object-lock-held caller interior ABI; no native VM page or lock ownership production')
        for a,n in[(STACK,0x2000),(UPL,0xb0),(EMPTY,4),(WORK,0x20),(OBJECT,0xb0),(BITMAP,0x10)]:add(c,a,n)
        x=c['registers'];x[19]=0;x[20]=WORK;x[21]=OBJECT;x[22]=span;x[23]=EMPTY;x[24]=0;x[25]=UPL;x[26]=0x4000;x[27]=0x4000;x[28]=OBJECT
        put(c,UPL+0x18,flags,4);put(c,UPL+0x20,0);put(c,UPL+0x88,BITMAP);put(c,UPL+0x94,1<<18,4)
        put(c,OBJECT+0x60,0);put(c,OBJECT+0xac,0x80001234,4);put(c,OBJECT+0x7c,0,4);put(c,BITMAP,0)
        if name=='unaligned-zero-span':put(c,UPL+0x20,0x123)
        if name=='blocked-waiter-real-wakeup':put(c,OBJECT+0x7c,0x10,4)
        if name=='kernel-dump-assertion':x[24]=0x10
        if name=='lite-bit-real-lookup':put(c,BITMAP,1)
        out.append(c)
    return out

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
    def invoke(_,ptr,out):
        c=ptr.contents;r=out.contents;r.status=4;r.stop=c.target;r.missing=c.target;r.returned=0;strict.append([4,c.target,c.target,0]);return 0
    bus=Bus(None,read,read,write,action);r=Result()
    status=lib.upl_abort_page_setup_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['sp'],invoke,None,C.byref(r))
    return dict(status=status,result=plain(r),accesses=accesses,strict=strict,errors=errors,
        blocks=[dict(address=p['address'],data=bytes(cells[p['address']+j]for j in range(len(bytes.fromhex(p['data'])))).hex())for p in c['blocks']])

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Path('../../upl-abort-page-setup'))
    p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True)
    k=KC(a.kernel);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);words={};decoded={}
    for pc in range(B+0x80fffa8,B+0x81000f0,4):
        raw=k.word(pc)[0];i=next(cs.disasm(raw,pc));words[pc]=raw;decoded[pc]=(i.mnemonic,i.op_str)
    if not(a.output/'inputs.json.gz').exists():
        save(a.output/'experiment.json',dict(hypothesis='real post-object-lock code clears blocked state, computes aligned span and preserves page lookup/free dependencies',
            expected='complete RAM, ordered accesses, all defined nonvolatile registers and strict ABI match independent C',native_inventory_added=False,old_inputs_replayed=0))
        save(a.output/'source.json',dict(build='21G93',target='10063.142.1~1',public_source='XNU10063.141.1/osfmk/vm/vm_pageout.c:8430-8508',
            words=[[pc,raw.hex(),*decoded[pc]]for pc,raw in words.items()]))
        compressed(a.output/'inputs.json.gz',cases())
    inputs=load(a.output/'inputs.json.gz')
    for c in inputs:
        path=a.output/(c['name']+'-target.json.gz')
        if not path.exists():
            raw=copy.deepcopy(c)
            for block in raw['blocks']:block['data']=bytes.fromhex(block['data'])
            compressed(path,original(raw,words,decoded))
    unit=Path(__file__).with_name('abort_page_setup.c');library=a.output/'reference.so'
    build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(unit),'-o',str(library)],capture_output=True,text=True)
    (a.output/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
    lib=C.CDLL(str(library.resolve()));lib.upl_abort_page_setup_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,Invoke,C.c_void_p,C.POINTER(Result)]
    rows=[]
    for c in inputs:
        name=c['name'];path=a.output/(name+'-C.json.gz')
        if not path.exists():compressed(path,reference(lib,c))
        g=load(path);t=load(a.output/(name+'-target.json.gz'));r=g['result'];boundary=t['stop']in BOUNDARIES
        assert not g['errors'];assert(g['status'],r['stop'])==(0 if boundary else t['status'],t['stop']),(name,'stop')
        assert g['strict']==([]if boundary else t['strict']),(name,'strict')
        assert g['blocks']==t['blocks'],(name,'complete RAM');assert g['accesses']==t['accesses'],(name,'ordered accesses')
        for j in range(31):
            if r['valid_register_mask']&(1<<j):assert r['registers'][j]==t['frame']['x'][j],(name,'defined register',j)
        if r['pending']['target']:
            call=r['pending'];pending=t['pending'][-1]
            assert(call['pc'],call['target'],call['return_pc'])==(pending['pc'],pending['target'],pending['return_pc'])
            for j in range(8):
                if call['defined_argument_mask']&(1<<j):assert call['arguments'][j]==t['frame']['x'][j]
        rows.append(dict(name=name,status='PASS',retired_original_words=t['instructions']-(t['status']in(1,2,3)),stop=hex(t['stop']),ordered_accesses=len(t['accesses'])))
    result=dict(status='PASS_UPL_POST_OBJECT_LOCK_PAGE_SETUP',rows=rows,new_original_retired_words=sum(r['retired_original_words']for r in rows),
        old_inputs_replayed=0,successful_callee_services=0,native_VM_inventory_added=False)
    save(a.output/'checks.json',result);print({k:v for k,v in result.items()if k!='rows'})
if __name__=='__main__':main()
