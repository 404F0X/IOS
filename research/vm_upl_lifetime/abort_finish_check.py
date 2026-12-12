"""Original UPL occupancy/activity tail and actual per-page -> finish composition."""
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
from abort_range_check import Result as PageResult,UPL,PAGE,WORK,EMPTY,add,put,memory
OBJECT,SHADOW,BITMAP=[B+x for x in(0x15730000,0x15740000,0x15750000)]
class Result(C.Structure):
    _fields_=[('page',PageResult),('pending',Call)]+[(n,U)for n in
        'stop missing width reads writes upl object shadow offset vector occupied empty_published'.split()]+[
        ('status',C.c_uint),('reached_boundary',C.c_uint)]

def cases():
    settings=[
        ('device-notify',0x50),('device-no-notify-shadow',0x40),('device-kernel-object',0x2040),
        ('device-vector-notify',0x40),('lite-zero-span',0x110),('lite-first-occupied',0x110),
        ('lite-second-occupied',0x110),('lite-three-empty',0x110),('lite-padding-bit-occupied',0x110),
        ('packed-self-empty',0x10),('packed-other-occupied',0x10),
        ('indexed-missing-base',0x10),('indexed-self-empty',0x10),
        ('activity-last-waiter',0x50),('activity-underflow',0x50),('missing-empty-output',0x50),
        ('page-overwrite-through-empty',0x10),('page-queued-final-flush',0x10),('page-next-unimplemented',0x10)]
    out=[]
    for name,flags in settings:
        pipeline=name.startswith('page-')
        c=dict(name=name,entry=B+(0x81000f0 if pipeline else 0x81003bc),registers=[0]*30+[RETURN],
            sp=SP,blocks=[],boundaries=[B+0x8100048,B+0x810050c,B+0x81006a8],
            scope='explicit caller interior ABI, no native page/zone/lock lifecycle claim',pipeline=pipeline)
        for a,n in[(STACK,0x2000),(UPL,0x90),(PAGE,0x34),(WORK,0x40),(EMPTY,4),
            (OBJECT,0xb0),(SHADOW,0xb0),(BITMAP,0x18)]:add(c,a,n)
        shadow=SHADOW if name=='device-no-notify-shadow'else OBJECT
        put(c,UPL+0x18,flags,4);put(c,UPL+0x20,0);put(c,UPL+0x28,0x4000,4)
        put(c,UPL+0x38,OBJECT);put(c,UPL+0x88,BITMAP)
        put(c,OBJECT,(OBJECT-B)>>6,4);put(c,OBJECT+0x74,1,2);put(c,OBJECT+0x78,2,4);put(c,OBJECT+0x7c,0,4)
        for i in range(3):put(c,BITMAP+8*i,0)
        put(c,EMPTY,0,4);put(c,WORK+8,0,4);put(c,PAGE+0x26,2,2);put(c,PAGE+0x2c,0xa201,4)
        put(c,SP+0x30,EMPTY+0x1000 if name=='missing-empty-output'else EMPTY)
        put(c,SP+0x3c,1 if name=='device-vector-notify'else 0,4);put(c,SP+0x4c,0x4000,4)
        put(c,SP+0x50,WORK);put(c,SP+0x58,2,4);put(c,SP+0x5c,0,4)
        r=c['registers'];r[19]=0x4000;r[20]=WORK;r[21]=shadow;r[22]=0x4000
        r[23]=0;r[24]=0;r[25]=UPL;r[26]=0;r[27]=PAGE;r[28]=OBJECT
        if name=='lite-zero-span':put(c,UPL+0x28,0,4)
        if name=='lite-first-occupied':put(c,BITMAP,1)
        if name=='lite-second-occupied':put(c,UPL+0x28,65*0x4000,4);put(c,BITMAP+8,2)
        if name=='lite-three-empty':put(c,UPL+0x28,131*0x4000,4)
        if name=='lite-padding-bit-occupied':put(c,BITMAP,1<<63)
        if name=='packed-other-occupied':put(c,OBJECT,(SHADOW-B)>>6,4)
        if name.startswith('indexed-'):
            put(c,OBJECT,0x80000002,4)
            if name=='indexed-self-empty':add(c,B+0x79d68f8,8);put(c,B+0x79d68f8,OBJECT-0x60)
        if name.startswith('activity-'):
            put(c,OBJECT+0x74,0,2);put(c,OBJECT+0x78,0 if name=='activity-underflow'else 1,4);put(c,OBJECT+0x7c,4,4)
        if name=='page-queued-final-flush':put(c,PAGE+0x2c,0x400,4);put(c,SP+0x5c,4,4)
        if name=='page-next-unimplemented':r[22]=0x8000
        out.append(c)
    return out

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
    bus=Bus(None,read,read,write,action);r=Result()
    status=lib.upl_abort_finish_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['sp'],invoke,None,C.byref(r))
    if status and not strict:strict.append([status,r.stop,r.missing,r.width])
    return dict(status=status,result=plain(r),accesses=accesses,strict=strict,calls=calls,errors=errors,
        blocks=[dict(address=p['address'],data=bytes(cells[p['address']+j]for j in range(len(bytes.fromhex(p['data'])))).hex())for p in c['blocks']])

def resume_pageability(c,parent,words,decoded,output):
    name=c['parent_case'];oldc=next(row for row in load(parent/'inputs.json.gz')if row['name']==name)
    old=load(parent/(name+'-target.json.gz'));assert old['stop']==B+0x810016c
    initial=memory(oldc['blocks']);delta={a:v for a,v in memory(c['blocks']).items()if initial.get(a)!=v}
    reads={a+j for op,pc,a,n,data in old['accesses']if op=='r'for j in range(n)}
    assert not set(delta)&reads
    save(output/(c['name']+'-prefix-proof.json'),dict(reused_original_words=old['instructions']-1,
        successful_read_overlap=0,added_explicit_bytes=len(delta),old_prefix_replayed=False))
    cells=memory(old['blocks']);cells.update(delta);frame=old['strict_before_frame']
    raw=copy.deepcopy(c);raw.update(entry=frame['pc'],registers=frame['x'],sp=frame['sp'],
        initial_nzcv=frame['nzcv']<<28,initial_q=frame['q'])
    raw['blocks']=[dict(address=p['address'],data=bytes(cells[p['address']+j]for j in range(len(bytes.fromhex(p['data'])))))for p in c['blocks']]
    compressed(output/(c['name']+'-suffix-input.json.gz'),encode(raw))
    suffix=original(raw,words,decoded);compressed(output/(c['name']+'-suffix-target.json.gz'),suffix)
    return dict(suffix,trace=old['trace'][:-1]+suffix['trace'],accesses=old['accesses']+suffix['accesses'],
        instructions=old['instructions']-1+suffix['instructions'],new_instructions=suffix['instructions'],
        reused_original_words=old['instructions']-1)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
    p.add_argument('--output',type=Path,default=Path('../../upl-abort-finish'))
    p.add_argument('--pageability-inputs',action='store_true')
    p.add_argument('--page-parent',type=Path,default=Path('../../upl-abort-finish'))
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True)
    k=KC(a.kernel);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);words={};decoded={}
    for lo,hi in[(0x810003c,0x8100048),(0x81000f0,0x810050c)]:
        for pc in range(B+lo,B+hi,4):
            raw=k.word(pc)[0];i=next(cs.disasm(raw,pc));words[pc]=raw;decoded[pc]=(i.mnemonic,i.op_str)
    if not(a.output/'inputs.json.gz').exists():
        save(a.output/'experiment.json',dict(hypothesis='actual occupancy tail classifies bitmap/packed queues then publishes empty/activity state; existing page algorithm reaches that tail on one Bus',
            expected='all declared RAM and ordered reads+writes, real VM pending arguments and strict failures agree with independent C',
            old_cases_replayed=0,successful_callee_services=0,native_inventory_added=False))
        save(a.output/'source.json',dict(build='21G93',target_version='10063.142.1~1',
            public_source='xnu-10063.141.1/osfmk/vm/vm_pageout.c:8658-8730; vm_page_queue pointer packing from target words',
            words=[[pc,raw.hex(),*decoded[pc]]for pc,raw in words.items()],
            unsupported=['8100048 next-page lookup loop','81006A8 assertion path','VM object collapse/unlock/wakeup callees']))
        inputs=cases()
        if a.pageability_inputs:
            inputs=[c for c in inputs if c['name']in('page-overwrite-through-empty','page-next-unimplemented')]
            for c in inputs:
                c['parent_case']=c['name'];c['name']+='-with-pageability'
                add(c,B+0xab81800,0x10);put(c,B+0xab81802,1,1)
                c['pageability_source']='explicit class2-pageable software interior ABI, as prior abort_range inputs; no native producer'
        compressed(a.output/'inputs.json.gz',inputs)
    inputs=load(a.output/'inputs.json.gz')
    for c in inputs:
        path=a.output/(c['name']+'-target.json.gz')
        if not path.exists():
            if a.pageability_inputs:result=resume_pageability(c,a.page_parent,words,decoded,a.output)
            else:
                raw=copy.deepcopy(c)
                for part in raw['blocks']:part['data']=bytes.fromhex(part['data'])
                result=original(raw,words,decoded)
            compressed(path,result)
    unit=Path(__file__).with_name('abort_finish.c');library=a.output/'reference.so'
    build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(unit),str(unit.with_name('abort_range.c')),str(unit.with_name('error_completion.c')),'-o',str(library)],capture_output=True,text=True)
    (a.output/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
    lib=C.CDLL(str(library.resolve()));lib.upl_abort_finish_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,Invoke,C.c_void_p,C.POINTER(Result)]
    rows=[]
    for c in inputs:
        name=c['name'];path=a.output/(name+'-C.json.gz')
        if not path.exists():compressed(path,reference(lib,c))
        got=load(path);t=load(a.output/(name+'-target.json.gz'));r=got['result'];assert not got['errors']
        assert(got['status'],r['stop'])==(t['status'],t['stop']),(name,'stop',r,t['stop'])
        strict=[]
        for item in t['strict']:
            if strict and item==strict[-1]:assert item[0]==2 and t['strict_before_frame']['pc']==item[1]
            else:strict.append(item)
        if strict!=t['strict']:save(a.output/(name+'-fault-hook-receipt.json'),dict(original=t['strict'],one_instruction_fault=strict,retired_between_duplicates=0))
        assert got['strict']==strict,(name,'strict',got['strict'],strict)
        assert got['blocks']==t['blocks'],(name,'complete declared RAM')
        assert got['accesses']==t['accesses'],(name,'ordered accesses',got['accesses'],t['accesses'])
        if r['pending']['target']:
            call=r['pending'];pending=t['pending'][-1]
            assert(call['pc'],call['target'],call['return_pc'])==(pending['pc'],pending['target'],pending['return_pc']),(name,'pending')
            for j in range(8):
                if call['defined_argument_mask']&(1<<j):assert call['arguments'][j]==t['frame']['x'][j],(name,'arg',j)
        rows.append(dict(name=name,status='PASS',retired_original_words=t['instructions']-(t['status']in(1,2)),
            new_retired_original_words=t.get('new_instructions',t['instructions'])-(t['status']in(1,2)),
            ordered_accesses=len(t['accesses']),stop=hex(t['stop']),occupied=r['occupied'],empty_published=r['empty_published'],page_pipeline=c['pipeline']))
    result=dict(status='PASS_UPL_PAGE_TO_OCCUPANCY_ACTIVITY_TAIL',cases=len(rows),rows=rows,
        bound_original_words=sum(r['retired_original_words']for r in rows),
        new_original_words=sum(r['new_retired_original_words']for r in rows),old_cases_replayed=0,successful_callee_services=0)
    save(a.output/'checks.json',result);print(result)
if __name__=='__main__':main()
