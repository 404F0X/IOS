"""Same-reset CChannelManager producer, real TaskPool caller and worker."""
from __future__ import annotations
import argparse,ctypes as C,copy,subprocess,types
from pathlib import Path
import mmu_runtime_environment as runtime
import mmu_runtime_thread_svc as svc
import mmu_runtime_traps as traps
from mmu_runtime_callbacks_check import load,save,fetch
from mmu_runtime_device_mapper_check import compressed,U,Read,Write,Action,Bus,snapshot
from mmu_runtime_environment_check import ScalarMemory,Invoke
from mmu_runtime_device_chain_check import plain
from mmu_runtime_thread_svc_check import number,beats,frame as cframe
from mmu_runtime_thread_schedule_check import intervals
from mmu_runtime_channel_task_schedule_check import WINDOWS as SCHEDULE_WINDOWS
from mmu_runtime_channel_task_publish_check import WINDOWS as PUBLISH_WINDOWS
from mmu_runtime_channel_object_lifecycle_check import WINDOWS as LIFECYCLE_WINDOWS
import mmu_runtime_channel_task_schedule_check as schedule
import mmu_runtime_channel_ipc_check as ipc
from mmu_runtime_channel_task_factory_check import Result as FactoryResult
from mmu_runtime_channel_task_factory_check import WINDOWS as FACTORY_WINDOWS
from mmu_runtime_channel_task_options_check import Result as OptionsResult
from mmu_runtime_channel_task_publish_check import Result as PublishResult

WINDOWS=SCHEDULE_WINDOWS+PUBLISH_WINDOWS+FACTORY_WINDOWS+tuple(w for w in LIFECYCLE_WINDOWS if w[0]!=0x3c058)+(
    (0x323c4,0x32734),(0x32e04,0x32ef8),(0x32f4c,0x32f50),
    (0xbc60,0xbc80),(0x2cf5c,0x2cf6c),(0x93bec,0x93ca8),(0x93544,0x936d0),
    (0x11f2c,0x12134),(0x38088,0x38268),(0x3bad0,0x3bb34),(0x3bbf4,0x3bcfc))

def store(a,name,bus,arch,f,initial,ram,bank,port,**extra):
    t=runtime.snapshot(bus,arch,f,initial_frame=initial,initial_ram=ram,
        initial_architecture=bank,initial_device_io=port,accesses=list(bus.accesses),
        target_saved_before_check=True,**extra)
    compressed(a.output/(name+'.json.gz'),t)
    compressed(a.output/'checkpoint.json.gz',runtime.snapshot(bus,arch,f))
    s=load(a.output/'source.json');s.setdefault('channel_worker_stages',[]).append(name)
    save(a.output/'source.json',s)
    print(name,hex(f.pc),f.error,hex(f.detail),sum(fetch(r)for r in bus.accesses),flush=True)

def build(a):
    builder=types.FunctionType(runtime.build.__code__,dict(vars(runtime),EXTRA=runtime.EXTRA+WINDOWS))
    binding,_=builder(a);return binding

def targets(a):
    a.output.mkdir(parents=True,exist_ok=True)
    if(a.output/'checkpoint.json.gz').exists():return
    save(a.output/'experiment.json',dict(
        hypothesis='actual11840 constructs a fresh CChannelManager using this reset own allocator, registry, SemaphorePool and SignalPool; actual11D3C passes that object, rather than the TaskPool, as TaskPool opaque context and11F2C recovers it through38088',
        ancestor=str(a.parent/'checkpoint.json.gz'),native_main_stop='88F4 awaiting AP GPIO7',
        function_ABI='independent base-channel constructor count1, file-backed name, actual CEnvironment parent; no attached shared buffers, optional callback disabled through11BA4',
        caller_ABI='11D3C priority20/tag70, the real6B38..6B54 setup for tag0/variant0',
        new_RAM=0,new_hardware_values=0,allocation_or_callee_success_services=0,
        old_pool_context_branch_reused=False,old_ancestors_replayed=0))
    code,words,_,_=build(a);s=load(a.parent/'source.json');s.update(words=words,channel_worker_stages=[])
    save(a.output/'source.json',s)
    _,bus,old,f,_=runtime.restore_checkpoint(a.payload,a.artifact_root,a.parent)
    assert(f.pc,f.error,f.detail)==(0x88f4,1,0x50188003c)
    arch=svc.Architecture(words);arch.restore(old.state());arch.bus=bus;bus.arch=arch;bus.code=code
    original=runtime.pool.frame_json(f)
    save(a.output/'native-waiting-caller.json',original)
    def call(name,entry,arguments,boundary):
        f.pc=entry;f.error=f.detail=0
        for i,v in enumerate(arguments):f.x[i]=v
        f.x[30]=0x7cac
        initial=runtime.pool.frame_json(f);ram=runtime.pool.pack_overlay({},bus.bytes)
        bank=svc.initial_architecture(bus,arch);port=bus.device_io.state();bus.accesses=[]
        engine=runtime.pool.load_abi(a.artifact_root).Native(bus,arch,f,a.output/'map-0/map.so')
        outcome=engine.run(boundary)
        store(a,name,bus,arch,f,initial,ram,bank,port,result=outcome,
            explicit_function_ABI=True,arguments=list(map(hex,arguments)),return_boundary=hex(boundary))
        return not f.error
    f.sp-=0x400
    if not call('actual-channel-allocation',0x940b4,[0xa8],0x7cac):return
    obj=f.x[0];save(a.output/'produced-object.json',dict(object=hex(obj),producer='actual940B4 result on this same Bus',size='0xA8'))
    if not call('actual-base-channel-construction',0x11840,[obj,0xb5bb8,0xd9638,1],0x7cac):return
    if not call('actual-optional-callback',0x11ba4,[obj,0,obj],0x7cac):return
    call('actual-channel-task-caller',0x11d3c,[obj,0x20,0x70],0x38268)

def continue_targets(a):
    s=load(a.output/'source.json')
    if 'actual-worker-context' in s['channel_worker_stages']:return
    code,words,_,_=build(a);s['words']=words;save(a.output/'source.json',s)
    _,bus,old,f,_=runtime.restore_checkpoint(a.payload,a.artifact_root,a.output)
    arch=svc.Architecture(words);arch.restore(old.state());arch.bus=bus;bus.arch=arch;bus.code=code
    engine=runtime.pool.load_abi(a.artifact_root).Native(bus,arch,f,a.output/'map-0/map.so')
    def before():
        initial=runtime.pool.frame_json(f);ram=runtime.pool.pack_overlay({},bus.bytes)
        bank=svc.initial_architecture(bus,arch);port=bus.device_io.state();bus.accesses=[]
        return initial,ram,bank,port
    if f.pc==0xa00cc and f.error==2:
        initial,ram,bank,port=before();result=engine.run(0x9b224)
        store(a,'actual-task-record-code-a00cc',bus,arch,f,initial,ram,bank,port,result=result)
        if f.error:return
    for name,entry,stop in [('actual-task-record',0x38268,0x9b224),('actual-task-options',0x9b224,0x38644),('actual-task-publication',0x38644,0x7cac)]:
        if f.pc!=entry:continue
        initial,ram,bank,port=before();result=engine.run(stop)
        store(a,name,bus,arch,f,initial,ram,bank,port,result=result)
        if f.error and f.pc!=0x9b764:return
    for cycle in range(1,4):
        if(f.pc,f.error,f.detail)!=(0x9b764,3,0xd4000001):return
        initial,ram,bank,port=before();bus.pc=f.pc
        word=int.from_bytes(bus.fetch(f.pc),'little');event=traps.enter_svc(arch,f,word,arch.inputs[traps.PROFILE_INPUT]);f.error=f.detail=0
        store(a,f'actual-SVC{cycle}-transition',bus,arch,f,initial,ram,bank,port,event=event)
        for suffix,stop in [('context',0x92c70),('selector',0x92d60)]:
            initial,ram,bank,port=before();result=engine.run(stop)
            store(a,f'actual-{suffix}{cycle}',bus,arch,f,initial,ram,bank,port,result=result)
            if f.error:return
        initial,ram,bank,port=before();bus.pc=f.pc
        word=int.from_bytes(bus.fetch(f.pc),'little');event=traps.eret(arch,f,word);f.error=f.detail=0
        store(a,f'actual-ERET{cycle}-transition',bus,arch,f,initial,ram,bank,port,event=event)
        name=['actual-task-wait','actual-caller-post','actual-task-wait-return'][cycle-1]
        initial,ram,bank,port=before();result=engine.run(0x11f2c if cycle==3 else 0x7cac)
        store(a,name,bus,arch,f,initial,ram,bank,port,result=result)
        if f.error and f.pc!=0x9b764:return
    if f.pc!=0x11f2c:return
    initial,ram,bank,port=before();result=engine.run(0x27d88)
    store(a,'actual-worker-context',bus,arch,f,initial,ram,bank,port,result=result)

def original(a):
    s=load(a.output/'source.json');rows=[]
    for name in s['channel_worker_stages']:
        if 'transition' in name:continue
        path=a.output/(name+'-original-checks.json')
        if path.exists():rows.append(load(path));continue
        t,bus,old,_,_=runtime.restore_checkpoint(a.payload,a.artifact_root,a.output,name)
        arch=svc.Architecture(s['words']);arch.restore(old.state());arch.bus=bus;bus.arch=arch
        result,observed=runtime.original(bus,arch,t,a.output/(name+'-original-pcs.gz'))
        row=dict(stage=name,status='PASS_NEW_ORIGINAL_WORDS',result=result,observed=observed)
        save(path,row);rows.append(row);print(name,result['instructions'],flush=True)
    save(a.output/'original-checks.json',dict(status='PASS_NEW_REAL_CHANNEL_WORKER_ORIGINALS',rows=rows,
        instructions=sum(r['result']['instructions']for r in rows)))

def compare_schedule(a):
    # The exact same algorithms receive this new chain's changed inputs.
    # Aliases change file names only, never a byte of Frame/RAM/architecture.
    aliases={}
    for cycle in range(1,4):
        tag=''if cycle==1 else str(cycle)
        for old,new in [(f'actual-SVC{tag}-transition',f'actual-SVC{cycle}-transition'),
            (f'actual-context{tag}-save',f'actual-context{cycle}'),
            (f'actual-selector{tag}-restore',f'actual-selector{cycle}'),
            (f'actual-ERET{tag}-transition',f'actual-ERET{cycle}-transition')]:aliases[old]=new
        aliases[['actual-Task-start-wait','actual-caller-after-wait','actual-Task-wait-return'][cycle-1]]=[
            'actual-task-wait','actual-caller-post','actual-task-wait-return'][cycle-1]
    source=load(a.output/'source.json');out=a.output/'schedule-C';out.mkdir(exist_ok=True)
    selected={k:v for k,v in aliases.items()if v in source['channel_worker_stages']}
    save(out/'same-Bus-stage-aliases.json',dict(target_directory=str(a.output),aliases=selected,
        RAM_imported=False,reason='reuse comparator/API only on the new real-channel chain actual initial states'))
    def redirect(path):
        if path==out/'source.json':return dict(source,channel_schedule_stages=list(selected))
        for old,new in selected.items():
            if path==out/(old+'.json.gz'):return load(a.output/(new+'.json.gz'))
        return load(path)
    args=copy.copy(a);args.output=out
    types.FunctionType(schedule.compare.__code__,dict(vars(schedule),load=redirect))(args)

def compare(a):
    source=load(a.output/'source.json');d=Path(__file__).parent
    core=['mmu_runtime_object_registry','mmu_runtime_sync','mmu_runtime_timer']
    units={'worker':['mmu_runtime_channel_worker','mmu_runtime_channel_objects','mmu_runtime_object_registry',
        'mmu_runtime_environment_pools','mmu_runtime_environment_hooks','mmu_runtime_sync',
        'mmu_runtime_timer','mmu_runtime_memory'],
        'factory':['mmu_runtime_channel_task_factory']+core,
        'options':['mmu_runtime_channel_task_options','mmu_runtime_thread_factory']+core,
        'publish':['mmu_runtime_channel_task_publish']+core}
    libraries={}
    for kind,names in units.items():
        library=a.output/('reference-'+kind+'.so')
        b=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[
            str(d/(n+'.c'))for n in names]+['-o',str(library)],capture_output=True,text=True)
        (a.output/('build-'+kind+'.log')).write_text(b.stdout+b.stderr);assert not b.returncode,b.stderr
        libraries[kind]=C.CDLL(str(library.resolve()))
    rows=[]
    first=['actual-channel-allocation','actual-base-channel-construction','actual-optional-callback',
        'actual-channel-task-caller','actual-task-record','actual-task-options','actual-task-publication','actual-worker-context']
    for name in first:
        if name not in source['channel_worker_stages']:continue
        t=load(a.output/(name+'.json.gz'));m=ScalarMemory(t,source,a.payload.read_bytes())
        if name=='actual-task-record'and'actual-task-record-code-a00cc'in source['channel_worker_stages']:
            tail=load(a.output/'actual-task-record-code-a00cc.json.gz');prefix=t
            t=dict(tail,**{k:v for k,v in prefix.items()if k.startswith('initial_')},
                accesses=prefix['accesses']+tail['accesses'])
            compressed(a.output/'actual-task-record-comparison-scope.json.gz',t)
            m=ScalarMemory(t,source,a.payload.read_bytes())
        arch=svc.Architecture(source['words']);arch.restore(t['initial_architecture']);arch.bus=m;m.arch=arch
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
            invokes.append(plain(call.contents));out.contents.status=4;out.contents.stop=call.contents.target
            out.contents.missing=call.contents.target;out.contents.daif=arch.values['daif'];return 0
        bus=Bus(None,read,read,write,action);f=t['initial_frame'];regs=(U*31)(*map(number,f['x']))
        kind='factory'if name=='actual-task-record'else'options'if name=='actual-task-options'else'publish'if name=='actual-task-publication'else'worker'
        lib=libraries[kind]
        Result={'factory':FactoryResult,'options':OptionsResult,'publish':PublishResult,'worker':ipc.Result}[kind]
        r=Result();cache=a.output/(name+'-C.json.gz')
        if cache.exists():c=load(cache);C.memmove(C.byref(r),bytes.fromhex(c['result_bytes']),C.sizeof(r))
        else:
            if kind in('options','publish'):
                fn=getattr(lib,'runtime_channel_task_options_reference'if kind=='options'else'runtime_channel_task_publish_reference')
                fn.argtypes=[C.POINTER(Bus),C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
                status=fn(C.byref(bus),regs,number(f['sp']),arch.values['daif'],1,invoke,None,C.byref(r))
            else:
                fn=getattr(lib,'runtime_channel_task_factory_reference'if kind=='factory'else'runtime_channel_worker_reference')
                fn.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
                status=fn(C.byref(bus),number(f['pc']),regs,number(f['sp']),number(f['x'][30]),arch.values['daif'],1,invoke,None,C.byref(r))
            c=dict(status=status,result=plain(r),result_bytes=bytes(r).hex(),errors=errors,strict=strict,invokes=invokes,
                accesses=accesses,architecture=arch.state(),ram_overlay=snapshot(m));compressed(cache,c)
        assert not c['errors'],c['errors']
        # Current worker's heap-owned stack is private to its function ABI.
        if name=='actual-worker-context':
            th=int.from_bytes(m.read(0xd9e28,8),'little');lo=int.from_bytes(m.read(th+0x38,8),'little');size=int.from_bytes(m.read(th+0x40,8),'little')
            pa=m.pa(lo,'r');m.stacks.extend([(lo,lo+size,'current Task stack'),(pa,pa+size,'physical Task stack')])
        aa=beats([x for x in c['accesses']if not m.stack(x[2])]);bb=beats([x for x in t['accesses']if not fetch(x)and not m.stack(x[2])])
        if aa!=bb:
            i=next((i for i,(x,y)in enumerate(zip(aa,bb))if x!=y),min(len(aa),len(bb)))
            save(a.output/(name+'-difference.json'),dict(index=i,actual=aa[max(0,i-3):i+8],expected=bb[max(0,i-3):i+8],counts=[len(aa),len(bb)]));raise AssertionError((name,i,len(aa),len(bb)))
        count=0
        for block,want in zip(c['ram_overlay'],t['ram_overlay'],strict=True):
            base=number(block['address']);x=bytes.fromhex(block['data']);y=bytes.fromhex(want['data'])
            assert base==number(want['address'])and len(x)==len(y)
            for lo,hi in intervals(base,len(x),m.stacks):assert x[lo-base:hi-base]==y[lo-base:hi-base],(name,hex(lo));count+=hi-lo
        assert c['architecture']==t['architecture'],(name,'architecture')
        assert t['initial_device_io']==t['device_io']
        if name in('actual-task-record','actual-channel-task-caller','actual-worker-context'):
            assert r.status==4 and r.stop==number(t['frame']['pc']),plain(r)
            for j,v in enumerate(r.pending.arguments):
                if r.pending.defined_argument_mask&(1<<j):assert v==number(t['frame']['x'][j]),(name,'actual pending argument',j)
        elif name=='actual-task-publication':assert(r.status,r.stop,r.missing)==(3,0x9b764,0xd4000001)
        else:assert not r.status and r.returned and r.value==number(t['frame']['x'][0]),plain(r)
        rows.append(dict(stage=name,status='PASS_REAL_SAME_BUS_FUNCTION_ABI',ordered_beats=len(aa),RAM_bytes=count,stop=hex(r.stop),value=hex(r.value)))
        print('C_PASS',name,hex(r.stop),len(aa),flush=True)
    save(a.output/'C-checks.json',dict(status='PASS_REAL_CHANNEL_PRODUCER_AND_WORKER',rows=rows))
    compare_schedule(a)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parent',type=Path,default=Path('../../ane-mmu-runtime-channel-handshake'))
    p.add_argument('--output',type=Path,default=Path('../../ane-channel-worker'))
    p.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    p.add_argument('--artifact-root',type=Path,default=Path('../recovered-artifacts'))
    p.add_argument('--base-map',type=Path,default=Path('../../ane-target-task/dma-map'))
    p.add_argument('--targets-only',action='store_true')
    p.add_argument('--continue-targets',action='store_true')
    p.add_argument('--oracle-only',action='store_true');p.add_argument('--compare-only',action='store_true')
    a=p.parse_args();targets(a)
    if a.continue_targets:continue_targets(a)
    if a.oracle_only:original(a)
    if a.compare_only:compare(a)

if __name__=='__main__':main()
