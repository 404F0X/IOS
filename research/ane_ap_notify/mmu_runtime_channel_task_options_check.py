"""Resume only the saved same-reset TaskPool9B224 call, with live options."""
from __future__ import annotations
import argparse,ctypes as C,subprocess
from pathlib import Path
import mmu_runtime_environment as runtime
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

def restore_saved_factory(payload,artifact_root,directory):
    """Restore the new final Frame on its own ancestor Bus, execute zero words."""
    import mmu_runtime_peripherals as peripherals
    from mmu_bootstrap import unpack
    source=load(directory/'source.json');parent=Path(source['channel_task_options_parent']).parent
    _,bus,arch,_,_=runtime.restore_checkpoint(payload,artifact_root,parent,'actual-task-request-target')
    saved=load(directory/'actual-option-aware-factory.json.gz')
    bus.bytes=unpack(saved['ram_overlay']);arch.restore(saved['architecture'])
    bus.mmio_input=saved['mmio_input'];bus.mmio_writes=list(saved['mmio_writes'])
    bus.fetches=saved['fetches'];bus.walk_count=saved['walk_count']
    peripherals.io.restore(bus,saved['device_io'],peripherals.FiniteASC)
    abi=runtime.pool.load_abi(artifact_root);frame=runtime.pool.restore_frame(abi,saved['frame'])
    return saved,bus,arch,frame,abi.Native(bus,arch,frame,parent/'map-0/map.so')

def target(args):
    args.output.mkdir(parents=True,exist_ok=True)
    path=args.output/'actual-option-aware-factory.json.gz'
    if path.exists():return
    save(args.output/'experiment.json',dict(
        hypothesis='the saved real38268 request enters9B224 with three original option kinds and parallel stack values; actual allocation/context/registry and option writes reach38644 or a strict first missing input',
        input='only same-reset actual-task-request-target final Frame/RAM/architecture/Device and its existing file backing',
        native_call_entry='9B224',return_before='38644',parent=str(args.parent),
        new_RAM=0,new_hardware_observations=0,allocation_return_services=0,old_ancestor_instructions_replayed=0))
    source=load(args.parent/'source.json');source['channel_task_options_parent']=str(args.parent/'actual-task-request-target.json.gz')
    save(args.output/'source.json',source)
    _,bus,arch,frame,_=runtime.restore_checkpoint(args.payload,args.artifact_root,args.parent,'actual-task-request-target')
    assert(frame.pc,frame.error,frame.detail)==(0x9b224,0,0)
    initial=runtime.pool.frame_json(frame);ram=runtime.pool.pack_overlay({},bus.bytes)
    from mmu_runtime_thread_svc import initial_architecture
    before=initial_architecture(bus,arch);port=bus.device_io.state();bus.accesses=[]
    compressed(args.output/'input.json.gz',dict(frame=initial,ram=ram,architecture=before,device_io=port))
    engine=runtime.pool.load_abi(args.artifact_root).Native(bus,arch,frame,args.parent/'map-0/map.so')
    outcome=engine.run(0x38644)
    compressed(path,runtime.snapshot(bus,arch,frame,initial_frame=initial,initial_ram=ram,
        initial_architecture=before,initial_device_io=port,result=outcome,accesses=list(bus.accesses),
        target_saved_before_check=True,scope='9B224 option-aware factory only; retained real caller options'))
    print(dict(pc=hex(frame.pc),error=frame.error,detail=hex(frame.detail),
        instructions=sum(fetch(row)for row in bus.accesses)),flush=True)

def original(args):
    path=args.output/'original-checks.json'
    if path.exists():return
    t=load(args.output/'actual-option-aware-factory.json.gz')
    _,bus,arch,_,_=runtime.restore_checkpoint(args.payload,args.artifact_root,args.parent,'actual-task-request-target')
    from mmu_bootstrap import unpack
    bus.bytes=unpack(t['ram_overlay'])
    arch.restore(t['architecture']);bus.fetches=t['fetches'];bus.walk_count=t['walk_count']
    bus.mmio_writes=list(t['mmio_writes'])
    result,observed=runtime.original(bus,arch,t,args.output/'original-pcs.gz')
    save(path,dict(status='PASS_NEW_OPTION_FACTORY_ORIGINAL_WORDS',result=result,observed=observed))
    print('PASS_NEW_OPTION_FACTORY_ORIGINAL_WORDS',result['instructions'])

def compare(args):
    directory=Path(__file__).parent;library=args.output/'reference.so';source=load(args.output/'source.json')
    cache=args.output/'C-target.json.gz'
    if not args.cached_reference:
        command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[
            str(directory/(n+'.c'))for n in ('mmu_runtime_channel_task_options','mmu_runtime_thread_factory',
            'mmu_runtime_object_registry','mmu_runtime_sync','mmu_runtime_timer')]+['-o',str(library)]
        built=subprocess.run(command,text=True,capture_output=True)
        (args.output/'build.log').write_text(built.stdout+built.stderr);assert not built.returncode,built.stderr
    t=load(args.output/'actual-option-aware-factory.json.gz');memory=ScalarMemory(t,source,args.payload.read_bytes())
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
        lib=C.CDLL(str(library.resolve()));fn=lib.runtime_channel_task_options_reference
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
    assert t['error']==0 and t['frame']['pc']=='0x38644'
    assert not r.status and r.returned and r.value==number(t['frame']['x'][0])
    options=[row for row in c['accesses']if 0x9b490<=row[1]<=0x9b51c]
    checks=dict(status='PASS_REAL_OPTION_AWARE_THREAD_FACTORY',instructions=sum(fetch(row)for row in t['accesses']),
        thread=hex(r.value),allocations=r.allocations,ordered_nonstack_beats=len(aa),full_nonstack_RAM=compared,
        option_accesses=options,callee_return_services=len(c['invokes']),new_hardware_observations=0,
        counter_before=t['initial_architecture']['inputs']['counter_observations']['position'],
        counter_after=t['architecture']['inputs']['counter_observations']['position'],scope='9B224 to original38644, actual saved TaskPool options')
    save(args.output/'checks.json',checks);print(checks)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parent',type=Path,default=Path('../../ane-channel-task-factory'))
    p.add_argument('--output',type=Path,default=Path('../../ane-channel-task-options'))
    p.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    p.add_argument('--artifact-root',type=Path,default=Path('../recovered-artifacts'))
    p.add_argument('--targets-only',action='store_true')
    p.add_argument('--oracle-only',action='store_true');p.add_argument('--cached-reference',action='store_true')
    args=p.parse_args();target(args)
    if args.oracle_only:original(args);return
    if not args.targets_only:compare(args)

if __name__=='__main__':main()
