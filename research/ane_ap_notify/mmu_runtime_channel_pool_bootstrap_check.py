"""New ordered software ancestor: actual SemaphorePool then SignalPool producers."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
import mmu_runtime_channel_ipc_check as ipc
from mmu_runtime_callbacks_check import image,load,save
from mmu_runtime_timer_check import pack,unpack
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed
from mmu_runtime_device_chain_check import plain
from mmu_runtime_environment_check import Call,Invoke
from mmu_runtime_gpio_io_check import LeafBus,Missing
from mmu_runtime_thread_svc_check import number,beats

ENV=0x680000
WINDOWS=((0x1dc8c,0x1dce0),(0x34abc,0x34b98),(0x34bf8,0x34bfc),
    (0x37378,0x373fc),(0x343dc,0x34400),(0x34478,0x34594),
    (0x93544,0x93974),(0x9a4e8,0x9a7a4),(0x9a83c,0x9a890),
    (0x9a978,0x9aaac),(0x99ed4,0x99f98),(0x9f300,0x9f4e8),
    (0xa5038,0xa5044),(0xa5068,0xa5070),(0xa5600,0xa561c),
    (0xa5674,0xa5680),(0xa57b0,0xa57c4),(0xa5354,0xa5380),(0xa58c0,0xa58c8),(0x9b958,0x9b964))
ALL_WINDOWS=((0x1dc84,0x1dc8c),(0x1dedc,0x1df58),(0x347dc,0x348f8),(0x34960,0x34964),
    (0x33098,0x3310c),(0x1e190,0x1e24c),(0x9c330,0x9c334))
class Result(C.Structure):
    _fields_=[('pending',Call)]+[(n,U)for n in
        'value environment semaphore_pool signal_pool stop missing width daif reads writes actions allocations'.split()]+[
            ('status',C.c_uint),('returned',C.c_uint)]
class AllResult(C.Structure):
    _fields_=[('pools',Result)]+[(n,U)for n in 'resource_pool heap_resource tree_resource'.split()]

def reference(lib,data,all_pools=False):
    memory=LeafBus(data['ram'],data['port']);errors=[];invokes=[];actions=[];daif=data['daif']
    @Read
    def read(_,pc,address,width,out):
        try:out[0]=int.from_bytes(memory.read(pc,address,width),'little');return 1
        except Missing:return 0
        except Exception as e:errors.append(repr(e));return 0
    @Write
    def write(_,pc,address,width,value):
        try:memory.write(pc,address,value.to_bytes(width,'little'));return 1
        except Missing:return 0
        except Exception as e:errors.append(repr(e));return 0
    @Action
    def action(_,kind,pc,operand,out):
        nonlocal daif
        if kind==8 and operand==0xd53b4228:out[0]=daif
        elif kind==1:daif|=operand<<6;out[0]=0
        elif kind==2:daif&=~(operand<<6);out[0]=0
        else:errors.append(('unknown architecture input',kind,pc,operand));return 0
        actions.append([kind,pc,operand,out[0]]);return 1
    @Invoke
    def invoke(_,call,out):
        invokes.append(plain(call.contents));out.contents.status=4;out.contents.stop=call.contents.target
        out.contents.missing=call.contents.target;out.contents.daif=daif;return 0
    bus=Bus(None,read,read,write,action);r=AllResult()if all_pools else Result()
    fn=lib.runtime_channel_all_pools_bootstrap_reference if all_pools else lib.runtime_channel_pool_bootstrap_reference
    status=fn(C.byref(bus),ENV,data['return_pc'],daif,1,invoke,None,C.byref(r))
    return dict(status=status,result=plain(r),errors=errors,invokes=invokes,accesses=memory.accesses,
        strict=memory.strict,ram_overlay=pack(memory.memory),device_io=memory.port,actions=actions,daif=daif)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output',type=Path,default=Path('../../ane-channel-pool-bootstrap'))
    p.add_argument('--parent',type=Path,default=Path('../../ane-channel-connected'))
    p.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    p.add_argument('--cached-reference',action='store_true');p.add_argument('--targets-only',action='store_true')
    p.add_argument('--all-pools',action='store_true')
    a=p.parse_args()
    if a.all_pools:a.output=a.output/'all-pools'
    a.output.mkdir(parents=True,exist_ok=True);windows=WINDOWS+(ALL_WINDOWS if a.all_pools else ())
    source_path=a.output/'source.json';input_path=a.output/'producer-input.json.gz';target_path=a.output/'producer-target.json.gz'
    raw=a.payload.read_bytes();segments,_=image(raw)
    def at(address,n):
        row=next(r for r in segments if r[1]<=address and address+n<=r[1]+r[3]);start=row[2]+address-row[1]
        return raw[start:start+n]
    if not source_path.exists():
        old=load(a.parent/'source.json');words={r[0]:r for r in old['words']}
        for lo,hi in windows:
            for i in Cs(CS_ARCH_ARM64,CS_MODE_ARM).disasm(at(lo,hi-lo),lo):words[i.address]=[i.address,i.bytes.hex(),i.mnemonic,i.op_str]
        save(source_path,dict(words=sorted(words.values()),windows=windows,
            ancestor=str(a.parent/'continuous-host-descriptors-objects-input.json.gz'),
            producer_entry='1DC84'if a.all_pools else'1DC8C',producer_boundary='1DCE0',consumer_entry='7478',
            procedure='new ordered software function-ABI calls on one initial Bus; producer first, consumer original incoming CPU second',
            native_main_continued=False,prior_consumer_target_imported=False))
        save(a.output/'experiment.json',dict(
            hypothesis='real SemaphorePool/SignalPool construction before the initial host call supplies the globals and inventories consumed by channel objects',
            expected='constructors publish508760 and508798, preserve same-Bus heap/registry, and return at1DCE0 before the consumer is executed',
            success='full nonstack RAM/order/Device/architecture matches original words, with no prefilled queue or success pointer',
            old_ABIs_rerun=0,native_hardware_inputs=0,allocator_return_services=0,pool_return_services=0))
    source=load(source_path)
    if not input_path.exists():
        consumer=load(Path(source['ancestor']));data=copy.deepcopy(consumer);ram=unpack(data['ram'])
        ram.update((ENV+j,0xcc)for j in range(0x100))
        def put(address,value,n=8):ram.update(enumerate(value.to_bytes(n,'little'),address))
        # The parent registry and method heap are the original initial Bus's
        # instances. Runtime allocation explicitly shares that heap instance.
        for address,value,n in [(ENV+0x10,0x670000,8),(ENV+0x70,0,8),(ENV+0x78,0,8),
            (ENV+0x80,0,8),(ENV+0xe0,32,8),(ENV+0xe8,32,8),
            (0x508760,0,8),(0x508798,0,8),(0x50ae20,ipc.HEAP,8),(0x50ac70,0,8),
            (0x50a410,1,4),(0x50a420,ipc.CHUNK,8),(0x50a428,0x4008,8)]:put(address,value,n)
        if a.all_pools:
            for base,size in [(ipc.POOL,0x58),(ipc.QUEUE,0x30),(ipc.CELLS,18),(ipc.MUTEX,0x18)]:
                for address in range(base,base+size):ram.pop(address,None)
            for address,value in [(0x508758,0),(ENV+0x68,0),(ENV+0xd8,32)]:put(address,value)
        ram.update(enumerate(b'Environment\0',ENV+0x18))
        for address in [0xb8256,0xb8271]+([0xb8201]if a.all_pools else[]):
            blob=at(address,80);ram.update(enumerate(blob[:blob.index(0)+1],address))
        data.update(entry=0x1dc84 if a.all_pools else 0x1dc8c,return_pc=0x1dce0,ram=pack(ram))
        data['registers'][19]=ENV
        data['origin']='new ordered ancestor derived only from connected initial software ABI; producer executes before host, not inserted at11898'
        data['producer_fixture']=dict(environment=hex(ENV),semaphore_count=32,signal_count=32,
            parent_registry='same existing670000',method_heap='same existing660000/661000 chunk',
            runtime_heap='explicit50AE20 aliases660000;50AC70 initially0',
            method_heap_regions='count1/base661000/span4008 declared before both calls',
            pool_globals_initially_zero=True,queue_storage_prefilled=False,resource_pointers_prefilled=False)
        if a.all_pools:data['producer_fixture'].update(resource_count=32,manual_mapper_pool_removed=True,
            real_order='1DC88 BL1DEDC -> ResourcePool/two actual mutexes/33098 hooks ->1DC8C SemaphorePool ->SignalPool')
        compressed(input_path,data);compressed(a.output/'consumer-original-input.json.gz',consumer)
    source=load(source_path);words={r[0]:r for r in source['words']}
    for lo,hi in windows:
        for i in Cs(CS_ARCH_ARM64,CS_MODE_ARM).disasm(at(lo,hi-lo),lo):words[i.address]=[i.address,i.bytes.hex(),i.mnemonic,i.op_str]
    if source['words']!=sorted(words.values()):
        source.update(words=sorted(words.values()),windows=windows);save(source_path,source)
    code={pc:bytes.fromhex(w)for pc,w,_,_ in source['words']};ins={pc:(m,o)for pc,_,m,o in source['words']}
    if not a.cached_reference and not target_path.exists():
        data=load(input_path)
        if a.all_pools:data['return_pc']=0x1dc8c
        compressed(target_path,ipc.original(code,ins,data))
    complete=a.output/'producer-target-complete.json.gz'
    target=load(complete if complete.exists()else target_path)
    while not a.cached_reference and target['status']==4 and target['stop']in code:
        old=target;data=copy.deepcopy(load(input_path));f=old['frame']
        data.update(entry=old['stop'],registers=[number(v)for v in f['x']],sp=number(f['sp']),
            q=f['q'],nzcv=number(f['nzcv']),ram=old['ram_overlay'],port=old['device_io'],daif=old['daif'])
        if a.all_pools and not(a.output/'semaphore-signal-target.json.gz').exists():data['return_pc']=0x1dc8c
        name='code-'+hex(old['stop']);compressed(a.output/(name+'-input.json.gz'),data)
        tail=ipc.original(code,ins,data);compressed(a.output/(name+'-target.json.gz'),tail)
        target=dict(tail,initial_frame=old['initial_frame'],initial_ram=old['initial_ram'],initial_device_io=old['initial_device_io'],
            initial_daif=old['initial_daif'],trace=old['trace']+tail['trace'],accesses=old['accesses']+tail['accesses'],
            actions=old['actions']+tail['actions'],instructions_retired=old['instructions_retired']+tail['instructions_retired'],
            uncommitted_failed_CAS_hooks=old['uncommitted_failed_CAS_hooks']+tail['uncommitted_failed_CAS_hooks'])
        compressed(complete,target)
    if a.all_pools and not a.cached_reference and target['returned']and target['stop']==0x1dc8c:
        old=target;data=copy.deepcopy(load(input_path));f=old['frame']
        data.update(entry=old['stop'],registers=[number(v)for v in f['x']],sp=number(f['sp']),
            q=f['q'],nzcv=number(f['nzcv']),ram=old['ram_overlay'],port=old['device_io'],daif=old['daif'])
        compressed(a.output/'semaphore-signal-input.json.gz',data)
        tail=ipc.original(code,ins,data);compressed(a.output/'semaphore-signal-target.json.gz',tail)
        target=dict(tail,initial_frame=old['initial_frame'],initial_ram=old['initial_ram'],initial_device_io=old['initial_device_io'],
            initial_daif=old['initial_daif'],trace=old['trace']+tail['trace'],accesses=old['accesses']+tail['accesses'],
            actions=old['actions']+tail['actions'],instructions_retired=old['instructions_retired']+tail['instructions_retired'],
            uncommitted_failed_CAS_hooks=old['uncommitted_failed_CAS_hooks']+tail['uncommitted_failed_CAS_hooks'])
        compressed(complete,target)
    if a.targets_only:
        print(dict(status=target['status'],stop=hex(target['stop']),missing=hex(target['missing']),new_words=target['instructions_retired']));return
    cache=a.output/'producer-C.json.gz'
    if not a.cached_reference and not cache.exists():
        directory=Path(__file__).parent;library=a.output/'reference.so'
        units=['mmu_runtime_channel_pool_bootstrap','mmu_runtime_environment_pools','mmu_runtime_object_registry','mmu_runtime_sync','mmu_runtime_timer','mmu_runtime_environment_hooks']
        command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[str(directory/(n+'.c'))for n in units]+['-o',str(library)]
        build=subprocess.run(command,capture_output=True,text=True);(a.output/'build.log').write_text(build.stdout+build.stderr)
        assert not build.returncode,build.stderr
        lib=C.CDLL(str(library.resolve()));lib.runtime_channel_pool_bootstrap_reference.argtypes=[C.POINTER(Bus),U,U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
        lib.runtime_channel_all_pools_bootstrap_reference.argtypes=[C.POINTER(Bus),U,U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(AllResult)]
        compressed(cache,reference(lib,load(input_path),a.all_pools))
    c=load(cache);r=c['result']['pools']if a.all_pools else c['result'];assert not c['errors'],c['errors']
    assert(r['status'],r['stop'],r['missing'],r['width'])==(target['status'],target['stop'],target['missing'],target['width']),(r,target['status'],hex(target['stop']),hex(target['missing']))
    actual,wanted=beats(ipc.nonstack(c['accesses'])),beats(ipc.nonstack(target['accesses']))
    if actual!=wanted:
        index=next((i for i,(x,y)in enumerate(zip(actual,wanted))if x!=y),min(len(actual),len(wanted)))
        save(a.output/'difference.json',dict(index=index,actual=actual[max(0,index-3):index+10],expected=wanted[max(0,index-3):index+10],counts=[len(actual),len(wanted)]))
        raise AssertionError(('ordered accesses',index,len(actual),len(wanted)))
    assert ipc.nonstack_ram(c['ram_overlay'])==ipc.nonstack_ram(target['ram_overlay']),'complete nonstack RAM'
    assert(c['strict'],c['device_io'],c['actions'],c['daif'])==(target['strict'],target['device_io'],target['actions'],target['daif']),'strict/Device/architecture'
    assert bool(r['returned'])==target['returned']
    if target['returned']:
        assert r['value']==target['value']
        data=load(a.output/'consumer-original-input.json.gz');data.update(ram=target['ram_overlay'],port=target['device_io'],daif=target['daif'])
        data['ordered_ancestor']=dict(input=str(input_path),target=str(complete if complete.exists()else target_path),producer_entry='1DC84'if a.all_pools else'1DC8C',producer_boundary='1DCE0',
            consumer_CPU='explicit original function-ABI incoming CPU, saved before producer',same_Bus_RAM=True,late_pool_admission=False)
        compressed(a.output/'consumer-input-after-producer.json.gz',data)
    checks=dict(status='PASS_CHANNEL_POOL_BOOTSTRAP',new_original_words=target['instructions_retired'],returned=target['returned'],
        stop=hex(r['stop']),missing=hex(r['missing']),semaphore_pool=hex(r['semaphore_pool']),signal_pool=hex(r['signal_pool']),
        nonstack_beats=len(actual),complete_nonstack_RAM_bytes=len(ipc.nonstack_ram(target['ram_overlay'])),allocations=r['allocations'],
        ordered_software_ancestor=True,old_ABIs_rerun=0,native_main_continued=False,allocator_return_services=0)
    if a.all_pools:checks.update({k:hex(c['result'][k])for k in ['resource_pool','heap_resource','tree_resource']})
    save(a.output/'checks.json',checks);print(checks)

if __name__=='__main__':main()
