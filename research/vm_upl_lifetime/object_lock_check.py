"""21G93 vm_object wrapper/exclusive rwlock: new strict, ordered Bus ABIs."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ane_ap_notify'))
from driver_shared_resource import B,KC,STACK,SP,RETURN,GPR
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
import unicorn as uc
from unicorn import arm64_const as ar
from mmu_runtime_callbacks_check import load,save
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed
from mmu_runtime_device_chain_check import plain
from mmu_runtime_environment_check import Call,Invoke
from abort_range_check import memory,put,add

OBJECT,THREAD=B+0x15800000,B+0x15810000
WRAPPER,LOCK=B+0x80e9f58,B+0x802dc10
class Result(C.Structure):
    _fields_=[('pending',Call)]+[(n,U)for n in
        'value stop missing width reads writes actions object lock thread previous next attempts'.split()]+[
        ('status',C.c_uint),('returned',C.c_uint)]

def cases():
    def base(name,state=0):
        c=dict(name=name,entry=WRAPPER,registers=[0]*30+[RETURN],sp=SP,profile=1,
            blocks=[],initial_q=bytes(512).hex(),initial_nzcv=0x20000000,architecture={},
            private_stack=[STACK,SP],provenance='new independent finite software wrapper/lock ABI; no native kernel object/lock/thread/CPU inventory',
            software_global='explicit kernel_object comparison value0, except the explicit kernel-special case',
            Device=[],successful_callee_services=0,unicorn_cpu_model=3)
        add(c,STACK,0x2000);add(c,OBJECT,0x20);add(c,B+0xab5d048,8)
        put(c,B+0xab5d048,0);put(c,OBJECT+0x10,state,4);c['registers'][0]=OBJECT
        return c
    def thread(c):
        add(c,THREAD,0x500);c['architecture']['tpidr_el1']=THREAD
        put(c,THREAD+0x204,7,4);put(c,THREAD+0x4a0,0xa1b2c3d4,4)
    rows=[]
    c=base('wrapper-current-thread-unknown');rows.append(c)
    c=base('software-sleepable-exclusive',0x400000);thread(c);rows.append(c)
    c=base('software-nonsleepable-exclusive');thread(c);put(c,THREAD+0x1a8,3,4);rows.append(c)
    c=base('software-contended-slow-boundary',0x400001);thread(c);rows.append(c)
    c=base('software-nonsleepable-preemption-panic');thread(c);put(c,THREAD+0x1a8,0,4);rows.append(c)
    c=base('software-kernel-object-PAC-boundary');put(c,B+0xab5d048,OBJECT)
    for a,v in [(B+0xab5d008,9),(B+0xab51dc8,12),(B+0xab2c428,0x55)]:add(c,a,4);put(c,a,v,4)
    c['software_global']='explicit kernel_object==object and two counters plus trace frequency';rows.append(c)
    return rows

def linked_case(parent):
    name='ordinary-context-thread-to-object-lock'
    c=copy.deepcopy(next(c for c in load(parent/'inputs.json.gz')if c['name']==name))
    t=load(parent/(name+'-target.json.gz'));f=t['frame'];assert f['pc']==WRAPPER
    c.update(name='actual-context-callee-missing-kernel-object',entry=f['pc'],registers=f['x'],sp=f['sp'],
        initial_q=f['q'],initial_nzcv=f['nzcv']<<28,blocks=t['blocks'],private_stack=[STACK,SP],
        parent_target=str(parent/(name+'-target.json.gz')),inherited_prefix_words=t['instructions'],
        inherited_input='same declared postallocator/software-thread ABI, actual producer writes and callee Frame; no new bytes or CPU values',
        new_RAM=0,new_CPU=0)
    return c

def original_callsite(trace,decoded,lr):
    """A tail B preserves LR; its actual call boundary is the retired B PC."""
    if trace:
        pc=trace[-1]
        if decoded[pc][0] in ('b','bl','br','blr','braa','brab','braaz','brabz',
                              'blraa','blrab','blraaz','blrabz'):
            return pc
    return lr-4

def original(c,words,decoded):
    machine=uc.Uc(uc.UC_ARCH_ARM64,uc.UC_MODE_ARM);machine.ctl_set_cpu_model(ar.UC_CPU_ARM64_MAX)
    cells=memory(c['blocks']);pages={a&~0xfff for a in cells}|{pc&~0xfff for pc in words}|{c['registers'][30]&~0xfff}
    for p in pages:machine.mem_map(p,0x1000)
    for pc,word in words.items():machine.mem_write(pc,word)
    for block in c['blocks']:machine.mem_write(block['address'],bytes.fromhex(block['data']))
    for reg,v in zip(GPR,c['registers'],strict=True):machine.reg_write(reg,v)
    for j in range(32):machine.reg_write(ar.UC_ARM64_REG_Q0+j,int.from_bytes(bytes.fromhex(c['initial_q'])[j*16:j*16+16],'little'))
    machine.reg_write(ar.UC_ARM64_REG_SP,c['sp']);machine.reg_write(ar.UC_ARM64_REG_NZCV,c['initial_nzcv'])
    machine.reg_write(ar.UC_ARM64_REG_PC,c['entry']);accesses=[];events=[];strict=[];pending=[];trace=[]
    status=missing=width=retired=0
    def frame():return dict(x=[machine.reg_read(r)for r in GPR],sp=machine.reg_read(ar.UC_ARM64_REG_SP),pc=machine.reg_read(ar.UC_ARM64_REG_PC),
        nzcv=machine.reg_read(ar.UC_ARM64_REG_NZCV)>>28,q=b''.join(machine.reg_read(ar.UC_ARM64_REG_Q0+j).to_bytes(16,'little')for j in range(32)).hex())
    initial=frame()
    class Fault(Exception):pass
    def hook(_,access,address,n,value,user):
        nonlocal status,missing,width
        pc=machine.reg_read(ar.UC_ARM64_REG_PC)
        if any(address+j not in cells for j in range(n)):
            status=1 if access==uc.UC_MEM_READ else 2;missing=address;width=n;raise Fault()
        if access==uc.UC_MEM_READ:
            data=bytes(cells[address+j]for j in range(n));accesses.append(['r',pc,address,n,data.hex()]);machine.mem_write(address,data)
        else:
            data=(value&((1<<(8*n))-1)).to_bytes(n,'little');cells.update(enumerate(data,address));accesses.append(['w',pc,address,n,data.hex()])
    def unmapped(_,access,address,n,value,user):
        for p in range(address&~0xfff,((address+n-1)&~0xfff)+0x1000,0x1000):
            if p not in pages:machine.mem_map(p,0x1000);pages.add(p)
        return True
    machine.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,hook)
    machine.hook_add(uc.UC_HOOK_MEM_READ_UNMAPPED|uc.UC_HOOK_MEM_WRITE_UNMAPPED,unmapped)
    stop=c['entry']
    for _ in range(500):
        pc=machine.reg_read(ar.UC_ARM64_REG_PC);stop=pc
        if pc==c.get('return_sentinel',c['registers'][30]):break
        if pc not in words:
            status=4;missing=pc;lr=machine.reg_read(ar.UC_ARM64_REG_LR)
            pending.append(dict(pc=original_callsite(trace,decoded,lr),target=pc,return_pc=lr,arguments=[machine.reg_read(r)for r in GPR[:8]]));break
        op,args=decoded[pc];word=int.from_bytes(words[pc],'little');trace.append(pc)
        if op=='mrs':
            register=args.rsplit(',',1)[-1].strip()
            known=register in c['architecture'];event=dict(kind=8,pc=pc,operand=word,known=known)
            if known:event['value']=c['architecture'][register]
            events.append(event)
            if not known:status=3;missing=word;break
            machine.reg_write(GPR[word&31],event['value']);machine.reg_write(ar.UC_ARM64_REG_PC,pc+4)
        elif op=='paciza':status=4;missing=word;break
        elif op=='pacibsp':machine.reg_write(ar.UC_ARM64_REG_PC,pc+4)
        elif op=='retab':machine.reg_write(ar.UC_ARM64_REG_PC,machine.reg_read(ar.UC_ARM64_REG_LR))
        elif op=='autibsp':machine.reg_write(ar.UC_ARM64_REG_PC,pc+4)
        elif op=='casa'and c['profile']!=1:status=3;missing=word;break
        else:
            try:machine.emu_start(pc,0,count=1)
            except Fault:break
            except uc.UcError:
                if machine.reg_read(ar.UC_ARM64_REG_PC)not in words:retired+=1;continue
                raise
        retired+=1
    else:raise RuntimeError('finite object-lock scope exhausted')
    if status:strict.append([status,stop,missing,width])
    return dict(status=status,stop=stop,strict=strict,pending=pending,initial_frame=initial,frame=frame(),instructions=retired,
        trace=trace,architecture_events=events,accesses=accesses,Device=[],target_saved_before_C=True,
        atomic_profile='serialized single PE, Unicorn ARM64 MAX CASA transaction oracle',opaque_return_PAC_ABI=True,
        blocks=[dict(address=p['address'],data=bytes(cells[p['address']+j]for j in range(len(bytes.fromhex(p['data'])))).hex())for p in c['blocks']])

def reference(lib,c):
    cells=memory(c['blocks']);accesses=[];events=[];strict=[];calls=[];errors=[]
    @Read
    def read(_,pc,address,n,out):
        if any(address+j not in cells for j in range(n)):strict.append([1,pc,address,n]);return 0
        data=bytes(cells[address+j]for j in range(n));out[0]=int.from_bytes(data,'little');accesses.append(['r',pc,address,n,data.hex()]);return 1
    @Write
    def write(_,pc,address,n,value):
        if any(address+j not in cells for j in range(n)):strict.append([2,pc,address,n]);return 0
        data=value.to_bytes(n,'little');cells.update(enumerate(data,address));accesses.append(['w',pc,address,n,data.hex()]);return 1
    @Action
    def action(_,kind,pc,operand,out):
        if kind!=8 or pc!=B+0x802dc28 or operand!=0xd538d094:
            errors.append(['unexpected architecture',kind,pc,operand]);return 0
        known='tpidr_el1'in c['architecture'];event=dict(kind=kind,pc=pc,operand=operand,known=known)
        if known:event['value']=c['architecture']['tpidr_el1'];out[0]=event['value']
        else:strict.append([3,pc,operand,0])
        events.append(event);return int(known)
    @Invoke
    def invoke(_,p,out):
        call=p.contents;calls.append(plain(call));out.contents.status=4;out.contents.stop=call.target;out.contents.missing=call.target
        strict.append([4,call.target,call.target,0]);return 0
    bus=Bus(None,read,read,write,action);r=Result()
    status=lib.upl_object_lock_reference(C.byref(bus),c['entry'],c['registers'][0],c['registers'][30],c['profile'],invoke,None,C.byref(r))
    # Unsupported in-function PAC/atomic boundaries are produced by the model,
    # rather than by the Bus callback, and retain their actual PC/raw word.
    if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
    return dict(status=status,result=plain(r),strict=strict,calls=calls,errors=errors,architecture_events=events,accesses=accesses,
        blocks=[dict(address=p['address'],data=bytes(cells[p['address']+j]for j in range(len(bytes.fromhex(p['data'])))).hex())for p in c['blocks']])

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Path('../../upl-object-lock'))
    p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
    p.add_argument('--parent',type=Path,default=Path('../../upl-abort-context'))
    p.add_argument('--linked-only',action='store_true');p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args();a.output.mkdir(exist_ok=True,parents=True)
    assert(a.output/'experiment.json').exists();k=KC(a.kernel);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);words={};decoded={}
    for lo,hi in [(0x80e9f58,0x80e9fe4),(0x802dc10,0x802dcbc)]:
        for pc in range(B+lo,B+hi,4):
            raw=k.word(pc)[0];i=next(cs.disasm(raw,pc));words[pc]=raw;decoded[pc]=(i.mnemonic,i.op_str)
    if not(a.output/'source.json').exists():save(a.output/'source.json',dict(build='21G93',kernel=str(a.kernel),
        words=[[pc,w.hex(),*decoded[pc]]for pc,w in words.items()],
        caller='vm_object_lock80E9F58 -> lck_rw_lock_exclusive802DC10',
        source_concept='driver_start_context.c:ane_start_context_rwlock; exact PC/ordered access and strict bounds restored independently from this payload',
        native_TPIDR_known=False,private_stack='explicit ABI backing, opaque PAC return; C compares all nonprivate bytes'))
    inputs_path=a.output/('linked-inputs.json.gz'if a.linked_only else'inputs.json.gz')
    if not inputs_path.exists():compressed(inputs_path,[linked_case(a.parent)]if a.linked_only else cases())
    inputs=load(inputs_path)
    for c in inputs:
        path=a.output/(c['name']+'-target.json.gz')
        if not path.exists():compressed(path,original(c,words,decoded))
    if a.targets_only:print([(c['name'],load(a.output/(c['name']+'-target.json.gz'))['instructions'])for c in inputs]);return
    out=a.output/(a.reference_name+'-linked'if a.linked_only else a.reference_name);out.mkdir(exist_ok=True);libpath=out/'reference.so';d=Path(__file__).parent
    build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(d/'object_lock.c'),'-o',str(libpath)],capture_output=True,text=True)
    (out/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
    lib=C.CDLL(str(libpath.resolve()));lib.upl_object_lock_reference.argtypes=[C.POINTER(Bus),U,U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
    rows=[]
    for c in inputs:
        path=out/(c['name']+'-C.json.gz')
        if not path.exists():compressed(path,reference(lib,c))
        got=load(path);t=load(a.output/(c['name']+'-target.json.gz'));r=got['result'];lo,hi=c['private_stack']
        assert not got['errors'];assert(got['status'],r['stop'])==(t['status'],t['stop']),(c['name'],'stop',r,t['stop'])
        actual=[x for x in got['accesses']if not lo<=x[2]<hi];expected=[x for x in t['accesses']if not lo<=x[2]<hi]
        if actual!=expected:
            j=next((j for j,(x,y)in enumerate(zip(actual,expected))if x!=y),min(len(actual),len(expected)))
            save(out/(c['name']+'-difference.json'),dict(index=j,C=actual[max(0,j-2):j+5],original=expected[max(0,j-2):j+5],counts=[len(actual),len(expected)]));raise AssertionError((c['name'],'ordered access',j))
        gm,tm=memory(got['blocks']),memory(t['blocks']);assert all(v==tm[address]for address,v in gm.items()if not lo<=address<hi),(c['name'],'complete nonprivate RAM')
        assert got['strict']==t['strict'],(c['name'],'strict',got['strict'],t['strict'])
        assert got['architecture_events']==t['architecture_events'],(c['name'],'architecture')
        pending=r['pending']
        if pending['target']:
            target=t['pending'][-1];assert(pending['pc'],pending['target'],pending['return_pc'])==(target['pc'],target['target'],target['return_pc'])
            for j in range(8):
                if pending['defined_argument_mask']&(1<<j):assert pending['arguments'][j]==t['frame']['x'][j]
        if not t['status']:assert r['returned']and r['value']==t['frame']['x'][0]
        rows.append(dict(name=c['name'],status='PASS',new_retired_words=t['instructions'],stop=hex(t['stop']),
            missing=hex(r['missing']),thread=hex(r['thread']),previous=hex(r['previous']),next=hex(r['next']),
            returned=bool(r['returned']),ordered_nonprivate_accesses=len(actual)))
    checks=dict(status='PASS_VM_OBJECT_EXCLUSIVE_LOCK',cases=len(rows),new_retired_original_words=sum(r['new_retired_words']for r in rows),rows=rows,
        native_TPIDR_supplied=False,software_thread_lock_ABIs_separate=True,successful_callee_services=0,old_cases_executed=0)
    if a.linked_only:checks.update(inherited_prefix_words=inputs[0]['inherited_prefix_words'],new_RAM=0,new_CPU=0,actual_callee_Frame=True,parent_target=inputs[0]['parent_target'])
    save(out/'checks.json',checks);print(checks)
if __name__=='__main__':main()
