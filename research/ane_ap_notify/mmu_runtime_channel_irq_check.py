"""Actual same-reset27D88 registration; no new input or worker replay."""
from __future__ import annotations
import argparse,ctypes as C,subprocess,types
from pathlib import Path
import mmu_runtime_channel_worker_check as worker
import mmu_runtime_environment as runtime
import mmu_runtime_thread_svc as svc
from mmu_runtime_callbacks_check import load,save,fetch
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed,snapshot
from mmu_runtime_environment_check import ScalarMemory,Invoke
from mmu_runtime_device_chain_check import plain
from mmu_runtime_thread_svc_check import number,beats
from mmu_runtime_thread_schedule_check import intervals

class HookResult(C.Structure):
    from mmu_runtime_environment_check import Call
    _fields_=[('pending',Call)]+[(n,U)for n in 'value stop missing width daif reads writes actions current_thread owner recursion'.split()]+[
        ('status',C.c_uint),('returned',C.c_uint)]
class Result(C.Structure):
    _fields_=[('hooks',HookResult)]+[(n,U)for n in 'manager source slot record value stop missing width daif reads writes actions'.split()]+[
        ('status',C.c_uint),('returned',C.c_uint)]
WINDOWS=((0x27d88,0x27ea4),)

def targets(a):
    a.output.mkdir(exist_ok=True,parents=True);assert(a.output/'experiment.json').exists()
    if(a.output/'checkpoint.json.gz').exists():return
    build=types.FunctionType(worker.build.__code__,dict(vars(worker),WINDOWS=worker.WINDOWS+WINDOWS))
    code,words,_,_=build(a)
    source=load(a.parent/'source.json');source.update(words=words,channel_irq_stages=['actual-IRQ-registration'],
        channel_irq_parent=str(a.parent/'checkpoint.json.gz'),channel_irq_new_windows=WINDOWS,
        channel_irq_new_inputs=0,channel_irq_scope='actual27D88 to incoming LR11FA0; no producer/callback execution')
    save(a.output/'source.json',source)
    _,bus,old,f,_=runtime.restore_checkpoint(a.payload,a.artifact_root,a.parent)
    assert f.pc==0x27d88 and list(f.x[:6])==[0x2000684720,0x70,0x12458,0x2000679710,0,0]and f.x[30]==0x11fa0
    arch=svc.Architecture(words);arch.restore(old.state());arch.bus=bus;bus.arch=arch;bus.code=code
    initial=runtime.pool.frame_json(f);ram=runtime.pool.pack_overlay({},bus.bytes);bank=svc.initial_architecture(bus,arch);port=bus.device_io.state()
    bus.accesses=[];f.error=f.detail=0
    engine=runtime.pool.load_abi(a.artifact_root).Native(bus,arch,f,a.output/'map-0/map.so');result=engine.run(0x11fa0)
    target=runtime.snapshot(bus,arch,f,initial_frame=initial,initial_ram=ram,initial_architecture=bank,initial_device_io=port,
        accesses=list(bus.accesses),target_saved_before_check=True,result=result)
    compressed(a.output/'actual-IRQ-registration.json.gz',target)
    compressed(a.output/'checkpoint.json.gz',runtime.snapshot(bus,arch,f))
    print('SAVED_NEW_IRQ',hex(f.pc),f.error,hex(f.detail),sum(fetch(r)for r in bus.accesses),flush=True)

def oracle(a):
    path=a.output/'original-checks.json'
    if path.exists():return load(path)
    target,bus,old,_,_=runtime.restore_checkpoint(a.payload,a.artifact_root,a.output,'actual-IRQ-registration')
    source=load(a.output/'source.json');arch=svc.Architecture(source['words']);arch.restore(old.state());arch.bus=bus;bus.arch=arch
    result,observed=runtime.original(bus,arch,target,a.output/'actual-IRQ-registration-original-pcs.gz')
    row=dict(status='PASS_ACTUAL_IRQ_ORIGINAL_WORDS',result=result,observed=observed);save(path,row);print(row,flush=True);return row

def compare(a):
    source=load(a.output/'source.json');target=load(a.output/'actual-IRQ-registration.json.gz')
    m=ScalarMemory(target,source,a.payload.read_bytes());arch=svc.Architecture(source['words']);arch.restore(target['initial_architecture']);arch.bus=m;m.arch=arch
    errors=[];strict=[];accesses=[];invokes=[]
    @Read
    def read(_,pc,address,width,out):
        try:
            data=m.read(address,width);out[0]=int.from_bytes(data,'little');accesses.append(['r',pc,address,width,data.hex()]);return 1
        except KeyError as e:strict.append(['r',pc,address,width,str(e)]);return 0
        except Exception as e:errors.append(repr(e));return 0
    @Write
    def write(_,pc,address,width,value):
        try:
            data=value.to_bytes(width,'little');m.write(address,data);accesses.append(['w',pc,address,width,data.hex()]);return 1
        except KeyError as e:strict.append(['w',pc,address,width,str(e)]);return 0
        except Exception as e:errors.append(repr(e));return 0
    @Action
    def action(_,kind,pc,operand,out):
        try:
            m.pc=pc;word=arch.sites[pc][0]
            if kind==8:assert operand==word
            out[0]=arch.operation(pc,word,operand if kind in(9,10)else 0,0);return 1
        except KeyError as e:strict.append(['a',kind,pc,operand,str(e)]);return 0
        except Exception as e:errors.append(repr(e));return 0
    @Invoke
    def invoke(_,call,out):
        invokes.append(plain(call.contents));out.contents.status=4;out.contents.stop=call.contents.target;out.contents.missing=call.contents.target;out.contents.daif=arch.values['daif'];return 0
    cache=a.output/'C.json.gz';r=Result()
    if cache.exists():c=load(cache);C.memmove(C.byref(r),bytes.fromhex(c['result_bytes']),C.sizeof(r))
    else:
        d=Path(__file__).parent;library=a.output/'reference.so'
        build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(d/'mmu_runtime_channel_irq.c'),'-o',str(library)],capture_output=True,text=True)
        (a.output/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
        lib=C.CDLL(str(library.resolve()));lib.runtime_channel_irq_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
        bus=Bus(None,read,read,write,action);f=target['initial_frame'];regs=(U*31)(*map(number,f['x']))
        status=lib.runtime_channel_irq_reference(C.byref(bus),number(f['pc']),regs,number(f['x'][30]),arch.values['daif'],1,invoke,None,C.byref(r))
        c=dict(status=status,result=plain(r),result_bytes=bytes(r).hex(),errors=errors,strict=strict,invokes=invokes,
            accesses=accesses,architecture=arch.state(),ram_overlay=snapshot(m));compressed(cache,c)
    assert not c['errors'],c['errors']
    # The callee spills live GPRs on this same worker's heap-owned stack.
    th=int.from_bytes(m.read(0xd9e28,8),'little');lo=int.from_bytes(m.read(th+0x38,8),'little');size=int.from_bytes(m.read(th+0x40,8),'little')
    pa=m.pa(lo,'r');m.stacks.extend([(lo,lo+size,'current Task stack'),(pa,pa+size,'physical Task stack')])
    actual=beats([x for x in c['accesses']if not m.stack(x[2])]);expected=beats([x for x in target['accesses']if not fetch(x)and not m.stack(x[2])])
    if actual!=expected:
        k=next((k for k,(x,y)in enumerate(zip(actual,expected))if x!=y),min(len(actual),len(expected)))
        save(a.output/'C-access-difference.json',dict(index=k,actual=actual[max(0,k-3):k+7],expected=expected[max(0,k-3):k+7],counts=[len(actual),len(expected)]));raise AssertionError(('ordered accesses',k))
    count=0
    for block,want in zip(c['ram_overlay'],target['ram_overlay'],strict=True):
        base=number(block['address']);x=bytes.fromhex(block['data']);y=bytes.fromhex(want['data']);assert base==number(want['address'])and len(x)==len(y)
        for lo,hi in intervals(base,len(x),m.stacks):assert x[lo-base:hi-base]==y[lo-base:hi-base],hex(lo);count+=hi-lo
    assert c['architecture']==target['architecture'],'complete architecture/bank/domain'
    assert target['initial_device_io']==target['device_io'],'Device untouched'
    if not target['error']:assert r.returned and not r.status and r.stop==number(target['frame']['pc'])and r.value==number(target['frame']['x'][0])
    else:assert r.stop==number(target['frame']['pc'])and r.status
    row=dict(status='PASS_REAL_SAME_BUS_IRQ_REGISTRATION',ordered_nonstack_beats=len(actual),complete_nonstack_RAM_bytes=count,
        stop=hex(r.stop),error=int(target['error']),value=hex(r.value),manager=hex(r.manager),source=hex(r.source),slot=hex(r.slot),record=hex(r.record),
        DAIF=hex(r.daif),architecture_and_Device_equal=True,new_RAM_CPU_MMIO_counter_values=0,old_worker_words_executed=0,
        raw_original_full_Frame_RAM_accesses='original-checks.json',C_comparison='function effects, full nonstack RAM/order and architecture; original private spills retained in raw targets')
    save(a.output/'C-checks.json',row);print(row,flush=True)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for key,path in [('parent','../../ane-channel-worker'),('output','../../ane-channel-irq'),('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
        ('artifact-root','../recovered-artifacts'),('base-map','../../ane-target-task/dma-map')]:p.add_argument('--'+key,type=Path,default=Path(path))
    p.add_argument('--targets-only',action='store_true');p.add_argument('--oracle-only',action='store_true');p.add_argument('--compare-only',action='store_true');a=p.parse_args()
    targets(a)
    if a.targets_only:return
    if not a.compare_only:oracle(a)
    if not a.oracle_only:compare(a)
if __name__=='__main__':main()
