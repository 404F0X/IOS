"""Continue this TaskPool request's actual exception/scheduler lifecycle."""
from __future__ import annotations
import argparse,ctypes as C,copy,subprocess,types
from pathlib import Path
import mmu_runtime_environment as runtime
import mmu_runtime_thread_svc as svc
import mmu_runtime_traps as traps
from mmu_runtime_channel_task_publish_check import WINDOWS as PUBLISH_WINDOWS
from mmu_runtime_callbacks_check import load,save,fetch
from mmu_runtime_device_mapper_check import compressed
from mmu_runtime_environment_check import ScalarMemory
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,snapshot
from mmu_runtime_device_chain_check import plain
from mmu_runtime_thread_svc_check import Frame,Bank,Transition,Context,frame as cframe,bank as cbank,number,beats
from mmu_runtime_thread_schedule_check import Result as Selection,intervals
from mmu_runtime_task_terminator_check import Result as WorkerResult

WINDOWS=svc.EXTRA+((0x38738,0x38820),(0x9c180,0x9c1a0),(0x9c254,0x9c268),(0x9ab1c,0x9ac74))

def store(args,name,bus,arch,frame,initial,ram,before,port,**extra):
    target=runtime.snapshot(bus,arch,frame,initial_frame=initial,initial_ram=ram,
        initial_architecture=before,initial_device_io=port,accesses=list(bus.accesses),
        target_saved_before_check=True,**extra)
    compressed(args.output/(name+'.json.gz'),target)
    compressed(args.output/'checkpoint.json.gz',runtime.snapshot(bus,arch,frame))
    source=load(args.output/'source.json');source.setdefault('channel_schedule_stages',[]).append(name)
    save(args.output/'source.json',source)
    print(name,hex(frame.pc),frame.error,hex(frame.detail),sum(fetch(r)for r in bus.accesses),flush=True)

def target(args):
    args.output.mkdir(parents=True,exist_ok=True)
    if(args.output/'checkpoint.json.gz').exists():return
    save(args.output/'experiment.json',dict(
        hypothesis='the actual9B764 request uses its own retained exception banks and ready queues to save current context, select the newly published priority47 Task, execute its startup/wait and eventually restore its actual caller',
        parent=str(args.parent/'actual-TaskPool-publish.json.gz'),new_RAM=0,new_hardware_observations=0,
        new_exception_profile=0,callee_success_services=0,passed_factory_or_publish_words_replayed=0))
    builder=types.FunctionType(runtime.build.__code__,dict(vars(runtime),EXTRA=runtime.EXTRA+PUBLISH_WINDOWS+WINDOWS))
    binding,_=builder(args);code,words,_,_=binding
    source=load(args.parent/'source.json');source.update(words=words,channel_schedule_stages=[])
    save(args.output/'source.json',source)
    _,bus,oldarch,frame,_=runtime.restore_checkpoint(args.payload,args.artifact_root,args.parent,'actual-TaskPool-publish')
    assert(frame.pc,frame.error,frame.detail)==(0x9b764,3,0xd4000001)
    arch=svc.Architecture(words);arch.restore(oldarch.state());arch.bus=bus;bus.arch=arch;bus.code=code
    assert arch.inputs[traps.PROFILE_INPUT]==traps.PROFILE
    initial=runtime.pool.frame_json(frame);ram=runtime.pool.pack_overlay({},bus.bytes)
    before=svc.initial_architecture(bus,arch);port=bus.device_io.state();bus.accesses=[];bus.pc=frame.pc
    word=int.from_bytes(bus.fetch(frame.pc),'little');event=traps.enter_svc(arch,frame,word,arch.inputs[traps.PROFILE_INPUT])
    frame.error=frame.detail=0
    store(args,'actual-SVC-transition',bus,arch,frame,initial,ram,before,port,event=event)
    engine=runtime.pool.load_abi(args.artifact_root).Native(bus,arch,frame,args.output/'map-0/map.so')
    for name,boundary in [('actual-context-save',0x92c70),('actual-selector-restore',0x92d60)]:
        initial=runtime.pool.frame_json(frame);ram=runtime.pool.pack_overlay({},bus.bytes)
        before=svc.initial_architecture(bus,arch);port=bus.device_io.state();bus.accesses=[]
        result=engine.run(boundary)
        store(args,name,bus,arch,frame,initial,ram,before,port,result=result)
        if frame.error:return
    initial=runtime.pool.frame_json(frame);ram=runtime.pool.pack_overlay({},bus.bytes)
    before=svc.initial_architecture(bus,arch);port=bus.device_io.state();bus.accesses=[];bus.pc=frame.pc
    word=int.from_bytes(bus.fetch(frame.pc),'little');event=traps.eret(arch,frame,word);frame.error=frame.detail=0
    store(args,'actual-ERET-transition',bus,arch,frame,initial,ram,before,port,event=event)

def continue_task(args):
    source=load(args.output/'source.json')
    if 'actual-Task-start-wait' in source['channel_schedule_stages']:return
    builder=types.FunctionType(runtime.build.__code__,dict(vars(runtime),EXTRA=runtime.EXTRA+PUBLISH_WINDOWS+WINDOWS))
    binding,_=builder(args);code,words,_,_=binding
    source['words']=words;save(args.output/'source.json',source)
    _,bus,oldarch,frame,_=runtime.restore_checkpoint(args.payload,args.artifact_root,args.output)
    assert(frame.pc,frame.error,frame.detail)==(0x9c254,0,0)
    arch=svc.Architecture(words);arch.restore(oldarch.state());arch.bus=bus;bus.arch=arch;bus.code=code
    initial=runtime.pool.frame_json(frame);ram=runtime.pool.pack_overlay({},bus.bytes)
    before=svc.initial_architecture(bus,arch);port=bus.device_io.state();bus.accesses=[]
    engine=runtime.pool.load_abi(args.artifact_root).Native(bus,arch,frame,args.output/'map-0/map.so')
    result=engine.run(0x7cac)
    store(args,'actual-Task-start-wait',bus,arch,frame,initial,ram,before,port,result=result)

def resume_cycle(args):
    source=load(args.output/'source.json')
    third=args.cycle==3;tag='3'if third else'2';last='actual-Task-wait-return'if third else'actual-caller-after-wait'
    if last in source['channel_schedule_stages']:return
    _,bus,oldarch,frame,_=runtime.restore_checkpoint(args.payload,args.artifact_root,args.output)
    arch=svc.Architecture(source['words']);arch.restore(oldarch.state());arch.bus=bus;bus.arch=arch
    engine=runtime.pool.load_abi(args.artifact_root).Native(bus,arch,frame,args.output/'map-0/map.so')
    def before():
        initial=runtime.pool.frame_json(frame);ram=runtime.pool.pack_overlay({},bus.bytes)
        bank=svc.initial_architecture(bus,arch);port=bus.device_io.state();bus.accesses=[]
        return initial,ram,bank,port
    if frame.pc==0x9b764:
        initial,ram,bank,port=before();bus.pc=frame.pc
        word=int.from_bytes(bus.fetch(frame.pc),'little')
        event=traps.enter_svc(arch,frame,word,arch.inputs[traps.PROFILE_INPUT]);frame.error=frame.detail=0
        store(args,'actual-SVC'+tag+'-transition',bus,arch,frame,initial,ram,bank,port,event=event)
    for name,entry,boundary in [('actual-context'+tag+'-save',0x92800,0x92c70),('actual-selector'+tag+'-restore',0x92c70,0x92d60)]:
        if frame.pc!=entry:continue
        initial,ram,bank,port=before();result=engine.run(boundary)
        store(args,name,bus,arch,frame,initial,ram,bank,port,result=result)
        if frame.error:return
    if frame.pc==0x92d60:
        initial,ram,bank,port=before();bus.pc=frame.pc;word=int.from_bytes(bus.fetch(frame.pc),'little')
        event=traps.eret(arch,frame,word);frame.error=frame.detail=0
        store(args,'actual-ERET'+tag+'-transition',bus,arch,frame,initial,ram,bank,port,event=event)
    initial,ram,bank,port=before();result=engine.run(0x11f2c if third else 0x7cac)
    store(args,last,bus,arch,frame,initial,ram,bank,port,result=result,
        component_boundary='actual caller-provided callback entry; business callback outside TaskPool request ABI'if third else None)

def original(args):
    source=load(args.output/'source.json');rows=[]
    for name in source['channel_schedule_stages']:
        if 'transition' in name:continue
        path=args.output/(name+'-original-checks.json')
        if path.exists():rows.append(load(path));continue
        t,bus,oldarch,_,_=runtime.restore_checkpoint(args.payload,args.artifact_root,args.output,name)
        arch=svc.Architecture(source['words']);arch.restore(oldarch.state());arch.bus=bus;bus.arch=arch
        result,observed=runtime.original(bus,arch,t,args.output/(name+'-original-pcs.gz'))
        row=dict(stage=name,status='PASS_NEW_ORIGINAL_WORDS',result=result,observed=observed)
        save(path,row);rows.append(row);print(name,result['instructions'],flush=True)
    save(args.output/'original-checks.json',dict(status='PASS_NEW_SCHEDULE_ORIGINAL_WORDS',rows=rows,
        instructions=sum(r['result']['instructions']for r in rows)))

def compare(args):
    source=load(args.output/'source.json');library=args.output/'reference.so'
    directory=Path(__file__).parent
    units=['mmu_runtime_channel_task_schedule','mmu_runtime_thread_svc','mmu_runtime_thread_schedule',
        'mmu_runtime_environment_pools','mmu_runtime_object_registry','mmu_runtime_environment_hooks',
        'mmu_runtime_sync','mmu_runtime_timer']
    build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[
        str(directory/(name+'.c'))for name in units]+['-o',str(library)],capture_output=True,text=True)
    (args.output/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
    lib=C.CDLL(str(library.resolve()));rows=[]
    for name in source['channel_schedule_stages']:
        t=load(args.output/(name+'.json.gz'));initial=cframe(t['initial_frame']);before=t['initial_architecture']
        cache=args.output/(name+'-C.json.gz')
        if 'transition' in name:
            incoming=cbank(before);result=Transition()
            fn=getattr(lib,'runtime_channel_task_eret_transition'if 'ERET' in name else 'runtime_channel_task_svc_transition')
            fn.argtypes=[C.POINTER(Frame),C.POINTER(Bank),C.c_uint,U,C.POINTER(Transition)]
            if cache.exists():c=load(cache);C.memmove(C.byref(result),bytes.fromhex(c['result_bytes']),C.sizeof(result))
            else:
                status=fn(C.byref(initial),C.byref(incoming),1,0xd69f03e0 if 'ERET' in name else 0xd4000001,C.byref(result))
                c=dict(status=status,result=plain(result),result_bytes=bytes(result).hex());compressed(cache,c)
            assert not result.status and result.completed
            assert bytes(result.frame)==bytes(cframe(t['frame']))
            assert bytes(result.bank)==bytes(cbank(t['architecture']))
            assert t['initial_ram']==t['ram_overlay']and t['initial_device_io']==t['device_io']
            assert before['translation_domain']==t['architecture']['translation_domain']
            assert before['inputs']==t['architecture']['inputs']
            assert len(t['architecture']['events'])==len(before['events'])+1
            rows.append(dict(stage=name,status='PASS_EXACT_TRANSITION_FRAME_BANK',stop=t['frame']['pc']))
            continue
        memory=ScalarMemory(t,source,args.payload.read_bytes());arch=svc.Architecture(source['words'])
        arch.restore(before);memory.arch=arch;arch.bus=memory
        starter=name=='actual-Task-start-wait';caller=name=='actual-caller-after-wait';waitreturn=name=='actual-Task-wait-return'
        if starter:
            thread=int.from_bytes(memory.read(0xd9e28,8),'little')
            low=int.from_bytes(memory.read(thread+0x38,8),'little')
            size=int.from_bytes(memory.read(thread+0x40,8),'little')
            assert low<=number(t['frame']['sp'])<low+size,(hex(low),hex(size))
            memory.stacks.append((low,low+size,'actual current Task own stack'))
            physical=memory.pa(low,'r');assert memory.pa(low+size-1,'r')==physical+size-1
            memory.stacks.append((physical,physical+size,'same Task stack physical bytes'))
        accesses=[];errors=[];strict=[]
        @Read
        def read(_,pc,address,width,out):
            try:
                data=memory.read(address,width);out[0]=int.from_bytes(data,'little');accesses.append(['r',pc,address,width,data.hex()]);return 1
            except KeyError as e:strict.append(['r',pc,address,width,str(e)]);return 0
            except Exception as e:errors.append(repr(e));return 0
        @Write
        def write(_,pc,address,width,value):
            try:
                data=value.to_bytes(width,'little');memory.write(address,data);accesses.append(['w',pc,address,width,data.hex()]);return 1
            except KeyError as e:strict.append(['w',pc,address,width,str(e)]);return 0
            except Exception as e:errors.append(repr(e));return 0
        @Action
        def action(_,kind,pc,operand,out):
            try:
                memory.pc=pc;word=arch.sites[pc][0]
                if kind==8:assert operand==word
                out[0]=arch.operation(pc,word,operand if kind in(9,10)else 0,0);return 1
            except KeyError as e:strict.append(['action',kind,pc,operand,str(e)]);return 0
            except Exception as e:errors.append(repr(e));return 0
        bus=Bus(None,read,read,write,action)
        selector='selector' in name;component=starter or caller or waitreturn
        result=WorkerResult()if component else Selection()if selector else Context()
        if cache.exists():
            c=load(cache);C.memmove(C.byref(result),bytes.fromhex(c['result_bytes']),C.sizeof(result))
        else:
            fn=getattr(lib,'runtime_channel_task_start_wait'if starter else 'runtime_channel_task_wait_return'if waitreturn else'runtime_channel_task_caller_post'if caller else
                'runtime_channel_task_selector'if selector else 'runtime_channel_task_context')
            if starter:
                fn.argtypes=[C.POINTER(Bus),C.POINTER(Frame),U,C.POINTER(WorkerResult)]
                status=fn(C.byref(bus),C.byref(initial),before['values']['daif'],C.byref(result))
            elif caller or waitreturn:
                fn.argtypes=[C.POINTER(Bus),C.POINTER(Frame),C.POINTER(WorkerResult)]
                status=fn(C.byref(bus),C.byref(initial),C.byref(result))
            elif selector:
                fn.argtypes=[C.POINTER(Bus),C.POINTER(Frame),U,C.POINTER(Selection)]
                status=fn(C.byref(bus),C.byref(initial),before['values']['daif'],C.byref(result))
            else:
                fn.argtypes=[C.POINTER(Bus),C.POINTER(Frame),C.POINTER(Context)]
                status=fn(C.byref(bus),C.byref(initial),C.byref(result))
            c=dict(status=status,result=plain(result),result_bytes=bytes(result).hex(),errors=errors,strict=strict,
                accesses=accesses,architecture=arch.state(),ram_overlay=snapshot(memory));compressed(cache,c)
        assert not c['errors'],c['errors']
        private=selector or starter
        wanted=[r for r in t['accesses']if not fetch(r)and(not private or not memory.stack(r[2]))]
        observed=[r for r in c['accesses']if not private or not memory.stack(r[2])]
        aa,bb=beats(observed),beats(wanted)
        if aa!=bb:
            i=next((i for i,(a,b)in enumerate(zip(aa,bb))if a!=b),min(len(aa),len(bb)))
            save(args.output/(name+'-difference.json'),dict(index=i,actual=aa[max(0,i-3):i+8],expected=bb[max(0,i-3):i+8],counts=[len(aa),len(bb)]))
            raise AssertionError((name,'ordered accesses',i,len(aa),len(bb)))
        compared=0
        for block,want in zip(c['ram_overlay'],t['ram_overlay'],strict=True):
            base=number(block['address']);data=bytes.fromhex(block['data']);expected=bytes.fromhex(want['data'])
            assert base==number(want['address'])and len(data)==len(expected)
            for lo,hi in intervals(base,len(data),memory.stacks if private else []):
                assert data[lo-base:hi-base]==expected[lo-base:hi-base],(name,hex(lo));compared+=hi-lo
        assert c['architecture']==t['architecture'],(name,'complete architecture')
        assert result.stop==number(t['frame']['pc'])
        if component:assert(result.status,result.missing)==(t['error'],number(t['detail'])),plain(result)
        else:assert not result.status
        if not starter:assert bytes(result.frame)==bytes(cframe(t['frame'])),(name,'full predicted Frame')
        else:
            # The scheduler consumes this actual escaped16-byte wait record.
            computed=ScalarMemory(dict(t,initial_ram=c['ram_overlay']),source,args.payload.read_bytes());computed.arch=arch
            current=int.from_bytes(computed.read(0xd9e28,8),'little')
            wait=int.from_bytes(computed.read(current+0x18,8),'little')
            final=ScalarMemory(dict(t,initial_ram=t['ram_overlay']),source,args.payload.read_bytes());final.arch=arch
            assert computed.read(wait,16)==final.read(wait,16)
            assert result.frame.sp==number(t['frame']['sp'])
        assert t['initial_device_io']==t['device_io']
        rows.append(dict(stage=name,status='PASS_FUNCTION_ABI_AND_ESCAPED_WAIT'if starter else'PASS_FULL_FRAME_RAM_ARCHITECTURE',ordered_beats=len(aa),RAM_bytes=compared,
            stop=t['frame']['pc'],selected_thread=hex(result.selected_thread)if selector else None))
    save(args.output/'C-checks.json',dict(status='PASS_CURRENT_TASK_SVC_CONTEXT_SELECTOR_ERET',rows=rows))
    print('PASS_CURRENT_TASK_SVC_CONTEXT_SELECTOR_ERET',len(rows))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parent',type=Path,default=Path('../../ane-channel-task-publish'))
    p.add_argument('--output',type=Path,default=Path('../../ane-channel-task-schedule'))
    p.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    p.add_argument('--artifact-root',type=Path,default=Path('../recovered-artifacts'))
    p.add_argument('--base-map',type=Path,default=Path('../../ane-target-task/dma-map'))
    p.add_argument('--targets-only',action='store_true')
    p.add_argument('--continue-task',action='store_true')
    p.add_argument('--compare-only',action='store_true')
    p.add_argument('--resume-cycle',action='store_true');p.add_argument('--oracle-only',action='store_true')
    p.add_argument('--cycle',type=int,choices=(2,3),default=2)
    args=p.parse_args();target(args)
    if args.continue_task:continue_task(args)
    if args.resume_cycle:resume_cycle(args)
    if args.oracle_only:original(args)
    if args.compare_only:compare(args)

if __name__=='__main__':main()
