"""Complete the real channel start caller through its own exception contexts."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess,types
from pathlib import Path
import mmu_runtime_channel_worker_check as worker
import mmu_runtime_environment as runtime
import mmu_runtime_thread_svc as svc
import mmu_runtime_traps as traps
from mmu_runtime_callbacks_check import load,save,fetch
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed,snapshot
from mmu_runtime_environment_check import ScalarMemory
from mmu_runtime_device_chain_check import plain
from mmu_runtime_thread_svc_check import Frame,Bank,Transition,Context,frame as cframe,bank as cbank,number,beats
from mmu_runtime_thread_schedule_check import Result as Selection
from mmu_runtime_thread_schedule_check import intervals
from mmu_runtime_task_terminator_check import Result

WINDOWS=worker.WINDOWS+((0x11e94,0x11ec4),(0x9a890,0x9a97c),(0x9aaac,0x9aac4),
    (0x9ac74,0x9af50),(0xa5654,0xa565c))

def store(a,name,bus,arch,f,initial,ram,bank,port,**extra):
    t=runtime.snapshot(bus,arch,f,initial_frame=initial,initial_ram=ram,
        initial_architecture=bank,initial_device_io=port,accesses=list(bus.accesses),
        target_saved_before_check=True,**extra)
    compressed(a.output/(name+'.json.gz'),t)
    compressed(a.output/'checkpoint.json.gz',runtime.snapshot(bus,arch,f))
    source=load(a.output/'source.json');source.setdefault('channel_start_return_stages',[]).append(name)
    save(a.output/'source.json',source)
    print(name,hex(f.pc),f.error,hex(f.detail),sum(fetch(r)for r in bus.accesses),flush=True)

def targets(a):
    a.output.mkdir(parents=True,exist_ok=True)
    if(a.output/'checkpoint.json.gz').exists():return
    save(a.output/'experiment.json',dict(hypothesis='the real blocked channel worker selects the outstanding System Thread post; its retained TaskPool and11D3C stacks consume the produced ready semaphore and eventually return the actual method caller',
        parent=str(a.parent/'checkpoint.json.gz'),expected='method7CAC return or first strict current-Bus dependency',
        new_RAM=0,new_hardware_values=0,new_counter_values=0,successful_callee_services=0,ancestor_replay=0))
    builder=types.FunctionType(worker.build.__code__,dict(vars(worker),WINDOWS=WINDOWS))
    code,words,_,_=builder(a)
    source=load(a.parent/'source.json');source.update(words=words,channel_start_return_stages=[])
    save(a.output/'source.json',source)
    _,bus,old,f,_=runtime.restore_checkpoint(a.payload,a.artifact_root,a.parent)
    assert(f.pc,f.error,f.detail)==(0x9b764,3,0xd4000001)
    arch=svc.Architecture(words);arch.restore(old.state());arch.bus=bus;bus.arch=arch;bus.code=code
    engine=runtime.pool.load_abi(a.artifact_root).Native(bus,arch,f,a.output/'map-0/map.so')
    def before():
        initial=runtime.pool.frame_json(f);ram=runtime.pool.pack_overlay({},bus.bytes)
        bank=svc.initial_architecture(bus,arch);port=bus.device_io.state();bus.accesses=[]
        return initial,ram,bank,port
    for cycle in range(1,5):
        assert(f.pc,f.error,f.detail)==(0x9b764,3,0xd4000001)
        initial,ram,bank,port=before();bus.pc=f.pc
        word=int.from_bytes(bus.fetch(f.pc),'little')
        event=traps.enter_svc(arch,f,word,arch.inputs[traps.PROFILE_INPUT]);f.error=f.detail=0
        store(a,f'actual-SVC{cycle}-transition',bus,arch,f,initial,ram,bank,port,event=event)
        for part,stop in [('context',0x92c70),('selector',0x92d60)]:
            initial,ram,bank,port=before();result=engine.run(stop)
            store(a,f'actual-{part}{cycle}',bus,arch,f,initial,ram,bank,port,result=result)
            if f.error:return
        initial,ram,bank,port=before();bus.pc=f.pc
        event=traps.eret(arch,f,int.from_bytes(bus.fetch(f.pc),'little'));f.error=f.detail=0
        store(a,f'actual-ERET{cycle}-transition',bus,arch,f,initial,ram,bank,port,event=event)
        initial,ram,bank,port=before();result=engine.run(0x7cac)
        store(a,f'actual-caller{cycle}',bus,arch,f,initial,ram,bank,port,result=result)
        if not f.error or(f.pc,f.error,f.detail)!=(0x9b764,3,0xd4000001):return

def original(a):
    source=load(a.output/'source.json');rows=[]
    for name in source['channel_start_return_stages']:
        if'transition'in name:continue
        p=a.output/(name+'-original-checks.json')
        if p.exists():rows.append(load(p));continue
        t,bus,old,_,_=runtime.restore_checkpoint(a.payload,a.artifact_root,a.output,name)
        arch=svc.Architecture(source['words']);arch.restore(old.state());arch.bus=bus;bus.arch=arch
        result,observed=runtime.original(bus,arch,t,a.output/(name+'-original-pcs.gz'))
        row=dict(stage=name,status='PASS_NEW_ORIGINALS',result=result,observed=observed)
        save(p,row);rows.append(row);print(name,result['instructions'],flush=True)
    save(a.output/'original-checks.json',dict(status='PASS_NEW_START_RETURN_ORIGINALS',rows=rows,
        instructions=sum(x['result']['instructions']for x in rows)))

def compare(a):
    source=load(a.output/'source.json');library=a.output/'reference.so';d=Path(__file__).parent
    units=['mmu_runtime_channel_start_return','mmu_runtime_thread_svc','mmu_runtime_thread_schedule',
        'mmu_runtime_environment_pools','mmu_runtime_object_registry','mmu_runtime_environment_hooks',
        'mmu_runtime_sync','mmu_runtime_timer']
    build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[
        str(d/(n+'.c'))for n in units]+['-o',str(library)],capture_output=True,text=True)
    (a.output/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
    lib=C.CDLL(str(library.resolve()));rows=[]
    for name in source['channel_start_return_stages']:
        t=load(a.output/(name+'.json.gz'));incoming=cframe(t['initial_frame']);cache=a.output/(name+'-C.json.gz')
        if'transition'in name:
            r=Transition();bank=cbank(t['initial_architecture'])
            fn=getattr(lib,'runtime_thread_eret_transition'if'ERET'in name else'runtime_thread_svc_transition')
            fn.argtypes=[C.POINTER(Frame),C.POINTER(Bank),C.c_uint,U,C.POINTER(Transition)]
            if cache.exists():c=load(cache);C.memmove(C.byref(r),bytes.fromhex(c['result_bytes']),C.sizeof(r))
            else:
                status=fn(C.byref(incoming),C.byref(bank),1,0xd69f03e0 if'ERET'in name else 0xd4000001,C.byref(r))
                c=dict(status=status,result=plain(r),result_bytes=bytes(r).hex());compressed(cache,c)
            assert not r.status and r.completed
            assert bytes(r.frame)==bytes(cframe(t['frame']))and bytes(r.bank)==bytes(cbank(t['architecture']))
            assert t['initial_ram']==t['ram_overlay']and t['initial_device_io']==t['device_io']
            for key in('translation_domain','inputs'):assert t['initial_architecture'][key]==t['architecture'][key]
            assert len(t['architecture']['events'])==len(t['initial_architecture']['events'])+1
            rows.append(dict(stage=name,status='PASS_REAL_EXCEPTION_TRANSITION',stop=t['frame']['pc']));continue
        m=ScalarMemory(t,source,a.payload.read_bytes());arch=svc.Architecture(source['words'])
        arch.restore(t['initial_architecture']);arch.bus=m;m.arch=arch
        errors=[];strict=[];accesses=[]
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
        selector='selector'in name;caller='caller'in name
        r=Result()if caller else Selection()if selector else Context()
        if cache.exists():c=load(cache);C.memmove(C.byref(r),bytes.fromhex(c['result_bytes']),C.sizeof(r))
        else:
            fn=getattr(lib,'runtime_channel_start_return_reference'if caller else'runtime_thread_schedule_reference'if selector else'runtime_thread_svc_context')
            bus=Bus(None,read,read,write,action)
            if selector:
                fn.argtypes=[C.POINTER(Bus),C.POINTER(Frame),U,C.POINTER(Selection)]
                status=fn(C.byref(bus),C.byref(incoming),arch.values['daif'],C.byref(r))
            else:
                fn.argtypes=[C.POINTER(Bus),C.POINTER(Frame),C.POINTER(Result if caller else Context)]
                status=fn(C.byref(bus),C.byref(incoming),C.byref(r))
            c=dict(status=status,result=plain(r),result_bytes=bytes(r).hex(),errors=errors,strict=strict,
                accesses=accesses,architecture=arch.state(),ram_overlay=snapshot(m));compressed(cache,c)
        assert not c['errors'],c['errors']
        # Keep the selector's established private-stack function ABI; full
        # original-word Unicorn covers those stack bytes. Caller/context
        # scopes below retain complete-stack/Frame comparison.
        aa=beats([x for x in c['accesses']if not selector or not m.stack(x[2])])
        bb=beats([x for x in t['accesses']if not fetch(x)and(not selector or not m.stack(x[2]))])
        if aa!=bb:
            k=next((k for k,(x,y)in enumerate(zip(aa,bb))if x!=y),min(len(aa),len(bb)))
            save(a.output/(name+'-access-difference.json'),dict(index=k,actual=aa[max(0,k-3):k+8],
                expected=bb[max(0,k-3):k+8],counts=[len(aa),len(bb)]));raise AssertionError((name,'ordered accesses',k,len(aa),len(bb)))
        compared=0
        for block,want in zip(c['ram_overlay'],t['ram_overlay'],strict=True):
            base=number(block['address']);data=bytes.fromhex(block['data']);expected=bytes.fromhex(want['data'])
            assert base==number(want['address'])and len(data)==len(expected)
            for lo,hi in intervals(base,len(data),m.stacks if selector else []):
                assert data[lo-base:hi-base]==expected[lo-base:hi-base],(name,'RAM',hex(lo));compared+=hi-lo
        assert c['architecture']==t['architecture'],(name,'complete architecture')
        if bytes(r.frame)!=bytes(cframe(t['frame'])):
            save(a.output/(name+'-frame-difference.json'),dict(actual=plain(r.frame),expected=t['frame']))
            raise AssertionError((name,'complete Frame'))
        assert r.stop==number(t['frame']['pc'])
        if caller:assert(r.status,r.missing)==(t['error'],number(t['detail'])),plain(r)
        else:assert not r.status
        assert t['initial_device_io']==t['device_io']
        rows.append(dict(stage=name,status='PASS_SELECTOR_FUNCTION_ABI_FRAME_RAM_ARCHITECTURE_AND_ORDER'if selector else'PASS_COMPLETE_FRAME_RAM_ARCHITECTURE_AND_ORDER',
            ordered_beats=len(aa),RAM_bytes=compared,stop=hex(r.stop)))
        print('C_PASS',name,hex(r.stop),len(aa),flush=True)
    last=load(a.output/(source['channel_start_return_stages'][-1]+'.json.gz'))
    save(a.output/'C-checks.json',dict(status='PASS_REAL_START_METHOD_RETURN',rows=rows,
        returned=last['frame']['pc']=='0x7cac'and not last['error'],return_frame=last['frame'],
        initial_counter_position=load(a.parent/'checkpoint.json.gz')['architecture']['inputs']['counter_observations']['position'],
        final_counter_position=last['architecture']['inputs']['counter_observations']['position'],
        new_RAM=0,new_hardware_values=0,new_counter_values=0,successful_callee_services=0))
    print('PASS_REAL_START_METHOD_RETURN',len(rows),last['frame']['pc'],flush=True)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parent',type=Path,default=Path('../../ane-channel-worker-ready'))
    p.add_argument('--output',type=Path,default=Path('../../ane-channel-start-return'))
    p.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    p.add_argument('--artifact-root',type=Path,default=Path('../recovered-artifacts'))
    p.add_argument('--base-map',type=Path,default=Path('../../ane-target-task/dma-map'))
    p.add_argument('--targets-only',action='store_true');p.add_argument('--oracle-only',action='store_true')
    p.add_argument('--compare-only',action='store_true');a=p.parse_args();targets(a)
    if a.oracle_only:original(a)
    if a.compare_only:compare(a)

if __name__=='__main__':main()
