"""Continue the real IRQ-registration return; no ancestor or IRQ replay."""
from __future__ import annotations
import argparse,ctypes as C,subprocess,types
from pathlib import Path
import mmu_runtime_channel_worker_check as worker
import mmu_runtime_environment as runtime
import mmu_runtime_thread_svc as svc
from mmu_runtime_callbacks_check import load,save,fetch
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed,snapshot
from mmu_runtime_environment_check import ScalarMemory
from mmu_runtime_device_chain_check import plain
from mmu_runtime_thread_svc_check import Frame,frame as cframe,number,beats
from mmu_runtime_task_terminator_check import Result

NAME='actual-channel-ready-wait'
WINDOWS=((0x27d88,0x27ea4),(0x11fa0,0x12134))


def target(a):
    a.output.mkdir(parents=True,exist_ok=True)
    if(a.output/'checkpoint.json.gz').exists():return
    save(a.output/'experiment.json',dict(
        hypothesis='the actual27D88 return is consumed at11FA0, the channel signals its genuine+50 semaphore, then waits on its genuine+58 semaphore and naturally publishes a current-thread escaped wait before requesting SVC',
        parent=str(a.parent/'checkpoint.json.gz'),expected='first normal pending wait/SVC or exact missing current-Bus input',
        new_RAM=0,new_hardware_values=0,new_counter_values=0,IRQ_return_services=0,ancestor_words_replayed=0))
    if not(a.parent/'checkpoint.json.gz').exists():
        raise RuntimeError('waiting for the real IRQ producer checkpoint; no substituted return')
    builder=types.FunctionType(worker.build.__code__,dict(vars(worker),WINDOWS=worker.WINDOWS+WINDOWS))
    code,words,_,_=builder(a)
    source=load(a.parent/'source.json');source.update(words=words,channel_worker_ready_stages=[NAME],
        channel_worker_ready_parent=str(a.parent/'checkpoint.json.gz'),channel_worker_ready_added_inputs=0)
    save(a.output/'source.json',source)
    _,bus,old,f,_=runtime.restore_checkpoint(a.payload,a.artifact_root,a.parent)
    assert(f.pc,f.error,f.detail)==(0x11fa0,0,0),'wait for the original IRQ method to return'
    arch=svc.Architecture(words);arch.restore(old.state());arch.bus=bus;bus.arch=arch;bus.code=code
    initial=runtime.pool.frame_json(f);ram=runtime.pool.pack_overlay({},bus.bytes)
    bank=svc.initial_architecture(bus,arch);port=bus.device_io.state();bus.accesses=[]
    engine=runtime.pool.load_abi(a.artifact_root).Native(bus,arch,f,a.output/'map-0/map.so')
    outcome=engine.run(0x12094)
    t=runtime.snapshot(bus,arch,f,initial_frame=initial,initial_ram=ram,
        initial_architecture=bank,initial_device_io=port,accesses=list(bus.accesses),
        target_saved_before_check=True,result=outcome)
    compressed(a.output/(NAME+'.json.gz'),t)
    compressed(a.output/'checkpoint.json.gz',runtime.snapshot(bus,arch,f))
    print('SAVED_NEW_READY',hex(f.pc),f.error,hex(f.detail),sum(fetch(r)for r in bus.accesses),flush=True)


def original(a):
    path=a.output/'original-checks.json'
    if path.exists():return load(path)
    t,bus,old,_,_=runtime.restore_checkpoint(a.payload,a.artifact_root,a.output,NAME)
    source=load(a.output/'source.json');arch=svc.Architecture(source['words'])
    arch.restore(old.state());arch.bus=bus;bus.arch=arch
    result,observed=runtime.original(bus,arch,t,a.output/(NAME+'-original-pcs.gz'))
    row=dict(status='PASS_ACTUAL_READY_ORIGINAL_WORDS',result=result,observed=observed)
    save(path,row);print('PASS_NEW_ORIGINALS',result['instructions'],flush=True);return row


def compare(a):
    t=load(a.output/(NAME+'.json.gz'));source=load(a.output/'source.json')
    cache=a.output/'C-target.json.gz';r=Result()
    m=ScalarMemory(t,source,a.payload.read_bytes());arch=svc.Architecture(source['words'])
    arch.restore(t['initial_architecture']);arch.bus=m;m.arch=arch
    errors=[];strict=[];accesses=[]
    @Read
    def read(_,pc,address,width,out):
        try:
            data=m.read(address,width);out[0]=int.from_bytes(data,'little')
            accesses.append(['r',pc,address,width,data.hex()]);return 1
        except KeyError as e:strict.append(['r',pc,address,width,str(e)]);return 0
        except Exception as e:errors.append(repr(e));return 0
    @Write
    def write(_,pc,address,width,value):
        try:
            data=value.to_bytes(width,'little');m.write(address,data)
            accesses.append(['w',pc,address,width,data.hex()]);return 1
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
    if cache.exists():
        c=load(cache);C.memmove(C.byref(r),bytes.fromhex(c['result_bytes']),C.sizeof(r))
    else:
        d=Path(__file__).parent;library=a.output/'reference.so'
        units=['mmu_runtime_channel_worker_ready','mmu_runtime_thread_svc','mmu_runtime_thread_schedule',
            'mmu_runtime_environment_pools','mmu_runtime_object_registry','mmu_runtime_environment_hooks',
            'mmu_runtime_sync','mmu_runtime_timer']
        b=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[
            str(d/(n+'.c'))for n in units]+['-o',str(library)],capture_output=True,text=True)
        (a.output/'build.log').write_text(b.stdout+b.stderr);assert not b.returncode,b.stderr
        lib=C.CDLL(str(library.resolve()));fn=lib.runtime_channel_worker_ready_reference
        fn.argtypes=[C.POINTER(Bus),C.POINTER(Frame),C.POINTER(Result)];fn.restype=C.c_int
        bus=Bus(None,read,read,write,action);incoming=cframe(t['initial_frame'])
        status=fn(C.byref(bus),C.byref(incoming),C.byref(r))
        c=dict(status=status,result=plain(r),result_bytes=bytes(r).hex(),errors=errors,strict=strict,
            accesses=accesses,architecture=arch.state(),ram_overlay=snapshot(m));compressed(cache,c)
    assert not c['errors'],c['errors']
    aa=beats(c['accesses']);bb=beats([x for x in t['accesses']if not fetch(x)])
    if aa!=bb:
        k=next((k for k,(x,y)in enumerate(zip(aa,bb))if x!=y),min(len(aa),len(bb)))
        save(a.output/'C-access-difference.json',dict(index=k,actual=aa[max(0,k-3):k+8],
            expected=bb[max(0,k-3):k+8],counts=[len(aa),len(bb)]))
        raise AssertionError(('ordered accesses',k,len(aa),len(bb)))
    assert c['ram_overlay']==t['ram_overlay'],'complete RAM including escaped/current/private stacks'
    assert c['architecture']==t['architecture'],'complete architecture'
    if bytes(r.frame)!=bytes(cframe(t['frame'])):
        save(a.output/'C-frame-difference.json',dict(actual=plain(r.frame),expected=t['frame']))
        raise AssertionError('complete Frame')
    assert(r.status,r.stop,r.missing)==(t['error'],number(t['frame']['pc']),number(t['detail'])),plain(r)
    assert t['initial_device_io']==t['device_io']
    # Extract lifecycle evidence from the saved actual final state, not C inputs.
    final=ScalarMemory(dict(t,initial_ram=t['ram_overlay'],initial_architecture=t['architecture']),source,a.payload.read_bytes())
    def word(address,width=8):return int.from_bytes(final.read(address,width),'little')
    obj=number(t['initial_frame']['x'][19]);current=word(0xd9e28);wait=word(current+0x18)
    result=dict(status='PASS_REAL_IRQ_RETURN_CHANNEL_READY_WAIT',ordered_beats=len(aa),
        RAM_bytes=sum(len(bytes.fromhex(x['data']))for x in t['ram_overlay']),
        stop=hex(r.stop),missing=hex(r.missing),channel=hex(obj),IRQ_registration_result=t['initial_frame']['x'][0],
        ready_semaphore=hex(word(obj+0x50)),ready_word=hex(word(word(obj+0x50))),
        wait_semaphore=hex(word(obj+0x58)),wait_word=hex(word(word(obj+0x58))),
        current_thread=hex(current),current_mode=word(current+0x2a,1),escaped_wait=hex(wait),
        escaped_wait_bytes=final.read(wait,16).hex()if wait else None,
        initial_counter_position=t['initial_architecture']['inputs']['counter_observations']['position'],
        final_counter_position=t['architecture']['inputs']['counter_observations']['position'],
        new_RAM=0,new_counter_observations=0,new_hardware_values=0,IRQ_success_services=0,
        full_Frame_RAM_architecture_and_ordered_accesses=True)
    save(a.output/'checks.json',result);print(result,flush=True)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parent',type=Path,default=Path('../../ane-channel-irq'))
    p.add_argument('--output',type=Path,default=Path('../../ane-channel-worker-ready'))
    p.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    p.add_argument('--artifact-root',type=Path,default=Path('../recovered-artifacts'))
    p.add_argument('--base-map',type=Path,default=Path('../../ane-target-task/dma-map'))
    p.add_argument('--targets-only',action='store_true');p.add_argument('--oracle-only',action='store_true');p.add_argument('--compare-only',action='store_true')
    a=p.parse_args();target(a)
    if a.oracle_only:original(a)
    if a.compare_only:compare(a)

if __name__=='__main__':main()
