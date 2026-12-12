"""Resume the saved real38644 TaskPool caller without replaying its factory."""
from __future__ import annotations
import argparse,ctypes as C,subprocess,types
from pathlib import Path
import mmu_runtime_environment as runtime
from mmu_runtime_channel_task_options_check import restore_saved_factory
from mmu_runtime_callbacks_check import load,save,fetch
from mmu_runtime_device_mapper_check import compressed

from mmu_runtime_environment_check import ScalarMemory,Call,Invoke
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,snapshot
from mmu_runtime_device_chain_check import plain
from mmu_runtime_peripherals import Architecture
from mmu_runtime_thread_svc_check import number,beats
from mmu_runtime_thread_schedule_check import intervals

class Result(C.Structure):
    _fields_=[('pending',Call)]+[(n,U)for n in 'value resource stop missing width daif reads writes actions allocations'.split()]+[('status',C.c_uint),('returned',C.c_uint)]

WINDOWS=((0x38268,0x38738),(0x38820,0x389f4),(0x9bf84,0x9c040),(0x9b9e4,0x9ba40),(0xa5764,0xa576c),(0xa559c,0xa55a4))

def target(args):
    args.output.mkdir(parents=True,exist_ok=True)
    if(args.output/'actual-TaskPool-publish.json.gz').exists():return
    save(args.output/'experiment.json',dict(
        hypothesis='the retained actual38644 factory return publishes its computed thread and registry ID to the original TaskPool record, applies the true requested priority, signals its existing semaphore and unwinds to original38268 caller',
        input='only same-reset actual-option-aware-factory final Frame/RAM/architecture/Device and existing code/file binding',
        entry='38644',return_before='7CAC',new_RAM=0,new_hardware_observations=0,
        allocator_or_callee_return_services=0,passed_factory_words_replayed=0))
    builder=types.FunctionType(runtime.build.__code__,dict(vars(runtime),EXTRA=runtime.EXTRA+WINDOWS))
    binding,_=builder(args);code,words,_,_=binding
    source=load(args.parent/'source.json');source.update(words=words,task_publish_parent=str(args.parent))
    save(args.output/'source.json',source)
    _,bus,arch,frame,_=restore_saved_factory(args.payload,args.artifact_root,args.parent)
    assert(frame.pc,frame.error,frame.detail)==(0x38644,0,0)
    bus.code=code;current=arch.state();arch=runtime.Architecture(words);arch.restore(current);arch.bus=bus;bus.arch=arch
    from mmu_runtime_thread_svc import initial_architecture
    initial=runtime.pool.frame_json(frame);ram=runtime.pool.pack_overlay({},bus.bytes)
    before=initial_architecture(bus,arch);port=bus.device_io.state();bus.accesses=[]
    compressed(args.output/'input.json.gz',dict(frame=initial,ram=ram,architecture=before,device_io=port))
    engine=runtime.pool.load_abi(args.artifact_root).Native(bus,arch,frame,args.output/'map-0/map.so')
    outcome=engine.run(0x7cac)
    compressed(args.output/'actual-TaskPool-publish.json.gz',runtime.snapshot(bus,arch,frame,
        initial_frame=initial,initial_ram=ram,initial_architecture=before,initial_device_io=port,
        result=outcome,accesses=list(bus.accesses),target_saved_before_check=True))
    print(dict(pc=hex(frame.pc),error=frame.error,detail=hex(frame.detail),
        instructions=sum(fetch(row)for row in bus.accesses)),flush=True)

def original(args):
    path=args.output/'original-checks.json'
    if path.exists():return
    t,bus,arch,_,_=runtime.restore_checkpoint(args.payload,args.artifact_root,args.output,'actual-TaskPool-publish')
    result,observed=runtime.original(bus,arch,t,args.output/'original-pcs.gz')
    save(path,dict(status='PASS_NEW_TASKPOOL_PUBLISH_ORIGINAL_WORDS',result=result,observed=observed))
    print('PASS_NEW_TASKPOOL_PUBLISH_ORIGINAL_WORDS',result['instructions'])

def compare(args):
    directory=Path(__file__).parent;library=args.output/'reference.so';source=load(args.output/'source.json')
    cache=args.output/'C-target.json.gz'
    if not args.cached_reference:
        command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[
            str(directory/(n+'.c'))for n in ('mmu_runtime_channel_task_publish',
            'mmu_runtime_object_registry','mmu_runtime_sync','mmu_runtime_timer')]+['-o',str(library)]
        built=subprocess.run(command,text=True,capture_output=True)
        (args.output/'build.log').write_text(built.stdout+built.stderr);assert not built.returncode,built.stderr
    t=load(args.output/'actual-TaskPool-publish.json.gz');memory=ScalarMemory(t,source,args.payload.read_bytes())
    arch=Architecture(source['words']);arch.restore(t['initial_architecture']);arch.bus=memory;memory.arch=arch
    errors=[];strict=[];accesses=[];invokes=[]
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
    @Invoke
    def invoke(_,call,out):
        invokes.append(plain(call.contents));out.contents.status=4;out.contents.stop=call.contents.target
        out.contents.missing=call.contents.target;out.contents.daif=arch.values['daif'];return 0
    r=Result();bus=Bus(None,read,read,write,action)
    if cache.exists():
        c=load(cache);C.memmove(C.byref(r),bytes.fromhex(c['result_bytes']),C.sizeof(r))
    else:
        lib=C.CDLL(str(library.resolve()));fn=lib.runtime_channel_task_publish_reference
        fn.argtypes=[C.POINTER(Bus),C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
        f=t['initial_frame'];regs=(U*31)(*map(number,f['x']))
        status=fn(C.byref(bus),regs,number(f['sp']),arch.values['daif'],1,invoke,None,C.byref(r))
        c=dict(status=status,result=plain(r),result_bytes=bytes(r).hex(),errors=errors,strict=strict,
            accesses=accesses,invokes=invokes,architecture=arch.state(),ram_overlay=snapshot(memory))
        compressed(cache,c)
    assert not c['errors'],c['errors']
    expected=[row for row in t['accesses']if not fetch(row)and not memory.stack(row[2])]
    actual=[row for row in c['accesses']if not memory.stack(row[2])]
    aa,bb=beats(actual),beats(expected)
    if aa!=bb:
        i=next((i for i,(x,y)in enumerate(zip(aa,bb))if x!=y),min(len(aa),len(bb)))
        save(args.output/'difference.json',dict(index=i,actual=aa[max(0,i-3):i+8],expected=bb[max(0,i-3):i+8],counts=[len(aa),len(bb)]))
        raise AssertionError(('ordered nonstack',i,len(aa),len(bb)))
    compared=0
    for block,row in zip(c['ram_overlay'],t['ram_overlay'],strict=True):
        base=number(block['address']);data=bytes.fromhex(block['data']);wanted=bytes.fromhex(row['data'])
        assert base==number(row['address'])and len(data)==len(wanted)
        for lo,hi in intervals(base,len(data),memory.stacks):
            assert data[lo-base:hi-base]==wanted[lo-base:hi-base],hex(lo);compared+=hi-lo
    assert c['architecture']==t['architecture'],'complete architecture'
    assert t['initial_device_io']==t['device_io']
    assert(t['error'],t['detail'],t['frame']['pc'])==(3,'0xd4000001','0x9b764')
    assert(r.status,r.stop,r.missing,r.returned)==(3,0x9b764,0xd4000001,0),plain(r)
    writes=[row for row in c['accesses']if row[0]=='w']
    checks=dict(status='PASS_REAL_TASKPOOL_PUBLICATION_TO_SVC',original_fetches=sum(fetch(row)for row in t['accesses']),
        thread=hex(r.value),record=hex(r.resource),ordered_nonstack_beats=len(aa),full_nonstack_RAM=compared,
        stop=hex(r.stop),missing=hex(r.missing),returned=bool(r.returned),callee_return_services=len(c['invokes']),
        counter_before=t['initial_architecture']['inputs']['counter_observations']['position'],
        counter_after=t['architecture']['inputs']['counter_observations']['position'],
        record_writes=[row for row in writes if row[1]in(0x3864c,0x38654)],
        priority_writes=[row for row in writes if row[1]in(0x9bfb8,0x9ba34)],
        new_RAM=0,new_hardware_observations=0,factory_words_replayed=0)
    oracle=args.output/'original-checks.json'
    if oracle.exists():checks['retired_original_instructions']=load(oracle)['result']['instructions']
    save(args.output/'checks.json',checks);print(checks)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parent',type=Path,default=Path('../../ane-channel-task-options'))
    p.add_argument('--output',type=Path,default=Path('../../ane-channel-task-publish'))
    p.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    p.add_argument('--artifact-root',type=Path,default=Path('../recovered-artifacts'))
    p.add_argument('--base-map',type=Path,default=Path('../../ane-target-task/dma-map'))
    p.add_argument('--targets-only',action='store_true')
    p.add_argument('--cached-reference',action='store_true');p.add_argument('--oracle-only',action='store_true')
    args=p.parse_args();target(args)
    if args.oracle_only:original(args);return
    if not args.targets_only:compare(args)

if __name__=='__main__':main()
