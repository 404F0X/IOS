"""Real context writer -> real lock/page setup -> abort and cleanup."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ane_ap_notify'))
from driver_shared_resource import B,KC,STACK,original,encode
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from mmu_runtime_callbacks_check import load,save
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed
from mmu_runtime_device_chain_check import plain
from mmu_runtime_environment_check import Invoke
from abort_range_check import memory,put
from abort_context_check import Result as ContextResult
from object_lock_check import Result as LockResult
from abort_page_setup_check import Result as SetupResult
from collapse_cleanup_check import Result as FinishResult
from abort_return_check import Result as EarlyResult
OBJECT=B+0x15730000
class Result(C.Structure):
    _fields_=[('context',ContextResult),('lock',LockResult),('setup',SetupResult),('finish',FinishResult),('early',EarlyResult)]+[
        (n,U)for n in 'reads writes actions value stop missing width object_lock_calls'.split()]+[
        (n,C.c_uint)for n in 'status returned early_entered page_setup_entered finish_entered'.split()]
def add(c,a,n):
    assert not any(a<p['address']+len(bytes.fromhex(p['data']))and p['address']<a+n for p in c['blocks'])
    c['blocks'].append(dict(address=a,data=bytes(n).hex()))
def cases(parent):
    rows=load(parent/'inputs.json.gz');names=['null-context-range-error','null-context-vector-zero-size','vector-empty-records-cleanup','context-range-error']
    out=[]
    for name in names:
        c=copy.deepcopy(next(c for c in rows if c['name']==name));c.update(parent_case=name,name=name+'-through-cleanup',mode='saved-context')
        out.append(c)
    c=copy.deepcopy(next(c for c in rows if c['name']=='ordinary-null-context-to-object-lock'))
    c.update(name='software-device-UPL-complete-postallocator',mode='full-new-input',parent_case=None)
    c['provenance']+=['separate explicit device UPL/VM object and non-kernel comparison/counter storage; real thread/lock writes executed by algorithms',
        'software initial object activity1, empty shadow, unheld sleepable rwlock; allocation failure X0=NULL is a postallocator ABI argument']
    upl=c['registers'][25];thread=c['architecture']['tpidr_el1'];c['registers'][20]=0;c['registers'][24]=0;c['registers'][26]=0x4000
    for a,n in[(OBJECT,0xb0),(B+0xab5d048,8),(B+0xabe9db0,0x38)]:add(c,a,n)
    for a,v,n in[(upl+0x18,0x50,4),(upl+0x20,0,8),(upl+0x28,0x4000,4),(upl+0x38,OBJECT,8),
        (OBJECT+0x10,0x400000,4),(OBJECT+0x14,0,4),(OBJECT+0x28,1,4),(OBJECT+0x48,0,8),
        (OBJECT+0x60,0,8),(OBJECT+0x74,0,2),(OBJECT+0x78,1,4),(OBJECT+0x7c,0,4),
        (thread+0x204,0,4),(thread+0x1e9,0,1),(B+0xab5d048,B+0x15900000,8),
        (c['registers'][23],0xfeedbeef,4)]:put(c,a,v,n)
    out.append(c);return out

def reference(lib,c):
    cells=memory(c['blocks']);accesses=[];strict=[];events=[];calls=[];errors=[]
    @Read
    def read(_,pc,a,n,out):
        if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
        d=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(d,'little');accesses.append(['r',pc,a,n,d.hex()]);return 1
    @Write
    def write(_,pc,a,n,v):
        if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
        d=v.to_bytes(n,'little');cells.update(enumerate(d,a));accesses.append(['w',pc,a,n,d.hex()]);return 1
    @Action
    def action(_,kind,pc,word,out):
        if kind!=8 or word&~31!=0xd538d080:errors.append([kind,pc,word]);return 0
        if'tpidr_el1'not in c['architecture']:strict.append([3,pc,word,0]);return 0
        out[0]=c['architecture']['tpidr_el1'];events.append(dict(kind=kind,pc=pc,operand=word,value=out[0]));return 1
    @Invoke
    def invoke(_,ptr,out):
        call=ptr.contents;calls.append(plain(call));r=out.contents;r.status=4;r.stop=call.target;r.missing=call.target;r.returned=0
        strict.append([4,call.target,call.target,0]);return 0
    bus=Bus(None,read,read,write,action);r=Result()
    status=lib.upl_abort_context_cleanup_reference(C.byref(bus),(U*31)(*c['registers']),c['sp'],1,invoke,None,C.byref(r))
    return dict(status=status,result=plain(r),accesses=accesses,strict=strict,architecture_events=events,calls=calls,errors=errors,
        blocks=[dict(address=p['address'],data=bytes(cells[p['address']+j]for j in range(len(bytes.fromhex(p['data'])))).hex())for p in c['blocks']])
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--parent',type=Path,default=Path('../../upl-abort-context'))
    p.add_argument('--output',type=Path,default=Path('../../upl-abort-context/cleanup'))
    p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True)
    if not(a.output/'inputs.json.gz').exists():
        save(a.output/'experiment.json',dict(hypothesis='the actual context writer supplies the same thread/UPL lock consumed by genuine cleanup; device UPL can complete postallocator processing',
            expected='composed C matches original RAM/order/actions/return without supplied callee returns',
            allocator='remains pending in original full entry; outcomes here are explicit interior ABI inputs',old_passed_inputs_replayed=0,native_inventory_added=False))
        compressed(a.output/'inputs.json.gz',cases(a.parent))
    inputs=load(a.output/'inputs.json.gz');k=KC(a.kernel);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);words={};decoded={}
    windows=[(0x80ffe00,0x8100670),(0x80e9f58,0x80e9fe4),(0x802dc10,0x802dcbc),(0x802e72c,0x802e8ac),(0x80e8418,0x80e8e20)]
    for lo,hi in windows:
        for pc in range(B+lo,B+hi,4):
            raw=k.word(pc)[0];i=next(cs.disasm(raw,pc));words[pc]=raw;decoded[pc]=(i.mnemonic,i.op_str)
    if not(a.output/'source.json').exists():save(a.output/'source.json',dict(build='21G93',target='10063.142.1~1',windows=windows,
        words=[[pc,raw.hex(),*decoded[pc]]for pc,raw in words.items()],return_PAC='explicit opaque return ABI, including tail AUTIBSP; not native PAC keys'))
    for c in inputs:
        name=c['name'];path=a.output/(name+'-target.json.gz')
        if path.exists():continue
        raw=copy.deepcopy(c);raw.update(boundaries=[],unicorn_cpu_model=3,opaque_return_pac=True)
        if c['mode']=='saved-context':
            parent=load(a.parent/(c['parent_case']+'-target.json.gz'));f=parent['frame'];assert f['pc']in[B+x for x in(0x810054c,0x81005d4,0x8100608)]
            raw.update(entry=f['pc'],registers=f['x'],sp=f['sp'],initial_nzcv=f['nzcv']<<28,initial_q=f['q'],
                blocks=[dict(address=p['address'],data=bytes.fromhex(p['data']))for p in parent['blocks']])
        else:
            parent=None
            for b in raw['blocks']:b['data']=bytes.fromhex(b['data'])
        compressed(a.output/(name+'-new-original-input.json.gz'),encode(raw))
        suffix=original(raw,words,decoded);compressed(a.output/(name+'-new-original-target.json.gz'),suffix)
        merged=dict(suffix,new_original_retired_words=suffix['instructions']-(suffix['status']in(1,2,3)),reused_parent_words=parent['instructions']if parent else 0)
        if parent:
            merged.update(accesses=parent['accesses']+suffix['accesses'],architecture_events=parent['architecture_events']+suffix['architecture_events'])
        compressed(path,merged)
    unit=Path(__file__).with_name('abort_context_cleanup.c');library=a.output/'reference.so'
    units=[unit]+[unit.with_name(n+'.c')for n in ('abort_context','object_lock','abort_page_setup','collapse_cleanup','object_collapse','abort_cleanup','abort_return','object_unlock','abort_finish','abort_range','error_completion')]
    build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*map(str,units),'-o',str(library)],capture_output=True,text=True)
    (a.output/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
    lib=C.CDLL(str(library.resolve()));lib.upl_abort_context_cleanup_reference.argtypes=[C.POINTER(Bus),C.POINTER(U),U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
    rows=[]
    for c in inputs:
        name=c['name'];path=a.output/(name+'-C.json.gz')
        if not path.exists():compressed(path,reference(lib,c))
        g=load(path);t=load(a.output/(name+'-target.json.gz'));r=g['result'];assert not g['errors'],g['errors']
        if t['status']==4 and t['trace'][-1]==B+0x81005a8:
            initial=memory(c['blocks']);caller=int.from_bytes(bytes(initial[c['sp']+0xc8+j]for j in range(8)),'little')
            assert(t['frame']['pc'],t['frame']['sp'],t['strict'])==(caller,c['sp']+0xd0,[[4,caller,caller,0]]),(name,'saved caller return boundary')
            receipt=a.output/(name+'-return-boundary-receipt.json')
            if not receipt.exists():save(receipt,dict(original_target=name+'-target.json.gz',original_status=t['status'],original_strict=t['strict'],
                retired_return_pc=B+0x81005a8,retired_return_word=words[B+0x81005a8].hex(),saved_caller=caller,restored_sp=t['frame']['sp'],
                reason='RETAB actually retired and restored the saved caller PC/SP; the generic harness classified the unmapped caller continuation as an unknown callee',
                normalized_function_status=0,guest_reexecuted=False,callee_return_supplied=False))
            t=dict(t,status=0,strict=[])
        assert(g['status'],r['stop'],g['strict'])==(t['status'],t['stop'],t['strict']),(name,'strict',g['strict'],t['strict'])
        private=lambda address:STACK<=address<c['sp']
        gm,tm=memory(g['blocks']),memory(t['blocks']);assert all(tm[a]==v for a,v in gm.items()if not private(a)),(name,'complete nonprivate RAM')
        assert[x for x in g['accesses']if not private(x[2])]==[x for x in t['accesses']if not private(x[2])],(name,'ordered accesses')
        assert g['architecture_events']==t['architecture_events'],(name,'architecture')
        if r['returned']:assert(r['value'],c['sp']+0xd0)==(t['frame']['x'][0],t['frame']['sp']),(name,'actual return ABI')
        if name=='software-device-UPL-complete-postallocator':
            upl=c['registers'][25];thread=c['architecture']['tpidr_el1'];read=lambda a,n:int.from_bytes(bytes(gm[a+j]for j in range(n)),'little')
            assert r['returned']and r['value']==0 and r['object_lock_calls']==1
            assert(read(upl+8,8),read(OBJECT+0x10,4),read(OBJECT+0x14,4),read(thread+0x204,4),read(OBJECT+0x78,4),read(c['registers'][23],4))==(0,0x400000,0,0,0,1)
        rows.append(dict(name=name,status='PASS',new_original_retired_words=t['new_original_retired_words'],reused_parent_words=t['reused_parent_words'],
            returned=r['returned'],value=r['value'],stop=hex(r['stop']),object_lock_calls=r['object_lock_calls'],
            page_setup_entered=r['page_setup_entered'],finish_entered=r['finish_entered']))
    result=dict(status='PASS_REAL_CONTEXT_WRITER_THROUGH_UPL_CLEANUP',rows=rows,new_original_retired_words=sum(r['new_original_retired_words']for r in rows),
        old_parent_words_replayed=0,native_inventory_added=False,successful_callee_services=0)
    save(a.output/'checks.json',result);print(result)
if __name__=='__main__':main()
