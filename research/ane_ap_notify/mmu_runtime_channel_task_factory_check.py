"""New TaskPool38268 calls on this reset's real CEnvironment-return Bus."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess,types
from pathlib import Path
import mmu_runtime_environment as runtime
from mmu_runtime_callbacks_check import load,save,fetch
from mmu_runtime_environment_check import ScalarMemory,Call,Invoke
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed,snapshot
from mmu_runtime_device_chain_check import plain
from mmu_runtime_peripherals import Architecture
from mmu_runtime_thread_svc_check import number,beats
from mmu_runtime_thread_schedule_check import intervals

WINDOWS=((0x38268,0x38738),(0xa00cc,0xa00f4))
FIELDS='value stop missing width daif reads writes actions allocations pool index record stack stack_size callee_sp'.split()
class Result(C.Structure):
    _fields_=[('pending',Call)]+[(n,U)for n in FIELDS]+[('status',C.c_uint),('returned',C.c_uint)]

def prepare(args):
    args.output.mkdir(parents=True,exist_ok=True)
    if not(args.output/'experiment.json').exists():
        save(args.output/'experiment.json',dict(
            hypothesis='actual38268 transforms the channel caller priority/stack units and consumes the already constructed same-reset TaskPool ring/row, then its real aligned allocator prepares the option-aware9B224 call',
            expected='reserved Task name returns0; ordinary explicit caller obtains a real record/stack and exposes exact9B224 option arrays without allocator or scheduler success',
            parent=str(args.parent),new_function_ABI=True,new_RAM_inputs=0,new_counter_inputs=0,
            TaskPool_RAM_imported_into_finite_channel_Bus=False,old_ancestors_replayed=0,
            scope='bounded real caller to option-aware thread-factory entry; callback11F2C is not executed'))
    names=['actual-task-request','reserved-name-return']
    source_path=args.output/'source.json'
    if not source_path.exists():
        builder=types.FunctionType(runtime.build.__code__,dict(vars(runtime),EXTRA=runtime.EXTRA+WINDOWS))
        binding,directory=builder(args);code,words,_,_=binding
        source=load(args.parent/'source.json');source.update(words=words,task_factory_cases=names,
            task_factory_windows=WINDOWS,task_factory_parent=str(args.parent),
            task_factory_ABI='same reset parent Bus copied only to independent branches; no old pool/current/heap producer executes')
        save(source_path,source)
    return names

def run_targets(args,names):
    from mmu_runtime_thread_svc import initial_architecture
    source=load(args.output/'source.json');code={number(pc):bytes.fromhex(w)for pc,w,_,_ in source['words']}
    for name in names:
        path=args.output/(name+'-target.json.gz')
        if path.exists():continue
        _,bus,arch,parent,_=runtime.restore_checkpoint(args.payload,args.artifact_root,args.parent)
        frame=runtime.pool.restore_frame(runtime.pool.load_abi(args.artifact_root),runtime.pool.frame_json(parent))
        frame.pc=0x38268;frame.sp-=0x400;frame.error=frame.detail=0
        pool=int.from_bytes(bus.read(0x5087a0,8),'little')
        # Name is the actual pool object's existing inline name. The literal
        # reserved-name branch uses the target's own string, not fresh RAM.
        arguments=[pool,pool+0x18 if name==names[0]else 0xbb1b4,0x20,0x180,0x11f2c,pool,1,0]
        for i,value in enumerate(arguments):frame.x[i]=value
        frame.x[30]=0x7cac
        bus.code=code;arch=runtime.Architecture(source['words']);arch.restore(load(args.parent/'checkpoint.json.gz')['architecture'])
        arch.bus=bus;bus.arch=arch
        initial=runtime.pool.frame_json(frame);ram=runtime.pool.pack_overlay({},bus.bytes)
        before=initial_architecture(bus,arch);port=bus.device_io.state();bus.accesses=[]
        compressed(args.output/(name+'-input.json.gz'),dict(
            frame=initial,ram=ram,architecture=before,device_io=port,
            source_parent=str(args.parent/'checkpoint.json.gz'),arguments=list(map(hex,arguments)),
            caller_parameters='priority20/stack_units180/callback11F2C/flag1 from actual11DA4 setup; name and opaque context are explicitly this real TaskPool, not a reconstructed channel instance',
            new_RAM=0,new_arch_values=0,callback_entry_executed=False))
        engine=runtime.pool.load_abi(args.artifact_root).Native(bus,arch,frame,args.output/'map-0/map.so')
        boundary=0x9b224 if name==names[0]else 0x7cac
        outcome=engine.run(boundary)
        compressed(path,runtime.snapshot(bus,arch,frame,initial_frame=initial,initial_ram=ram,
            initial_architecture=before,initial_device_io=port,result=outcome,
            accesses=list(bus.accesses),target_saved_before_check=True,
            explicit_function_boundary=hex(boundary)))
        print(name,hex(frame.pc),frame.error,hex(frame.detail),flush=True)

def compare(args,names):
    directory=Path(__file__).parent;library=args.output/'reference.so';source=load(args.output/'source.json')
    if not args.cached_reference:
        units=['mmu_runtime_channel_task_factory','mmu_runtime_object_registry','mmu_runtime_sync','mmu_runtime_timer']
        command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[
            str(directory/(n+'.c'))for n in units]+['-o',str(library)]
        built=subprocess.run(command,text=True,capture_output=True)
        (args.output/'build.log').write_text(built.stdout+built.stderr);assert not built.returncode,built.stderr
    lib=C.CDLL(str(library.resolve()));fn=lib.runtime_channel_task_factory_reference
    fn.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
    reports=[]
    for name in names:
        t=load(args.output/(name+'-target.json.gz'));cache=args.output/(name+'-C.json.gz')
        memory=ScalarMemory(t,source,args.payload.read_bytes());arch=Architecture(source['words'])
        arch.restore(t['initial_architecture']);arch.bus=memory;memory.arch=arch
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
                out[0]=arch.operation(pc,word,operand if kind==9 else 0,0);return 1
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
            initial=t['initial_frame'];values=(U*8)(*map(number,initial['x'][:8]))
            status=fn(C.byref(bus),0x38268,values,number(initial['sp']),0x7cac,arch.values['daif'],1,invoke,None,C.byref(r))
            c=dict(status=status,result=plain(r),result_bytes=bytes(r).hex(),errors=errors,strict=strict,
                accesses=accesses,invokes=invokes,architecture=arch.state(),ram_overlay=snapshot(memory))
            compressed(cache,c)
        assert not c['errors'],c['errors']
        rows=[row for row in t['accesses']if not fetch(row)and not memory.stack(row[2])]
        actual=[row for row in c['accesses']if not memory.stack(row[2])]
        aa,bb=beats(actual),beats(rows)
        if aa!=bb:
            i=next((i for i,(x,y)in enumerate(zip(aa,bb))if x!=y),min(len(aa),len(bb)))
            save(args.output/(name+'-difference.json'),dict(index=i,actual=aa[max(0,i-3):i+8],expected=bb[max(0,i-3):i+8],counts=[len(aa),len(bb)]))
            raise AssertionError((name,'ordered nonstack',i,len(aa),len(bb)))
        old=memory.blocks;memory.blocks=[(number(row['address']),bytearray.fromhex(row['data']))for row in c['ram_overlay']]
        compared=0
        for(base,data),row in zip(memory.blocks,t['ram_overlay'],strict=True):
            expected=bytes.fromhex(row['data']);assert base==number(row['address'])and len(data)==len(expected)
            for lo,hi in intervals(base,len(data),memory.stacks):
                assert data[lo-base:hi-base]==expected[lo-base:hi-base],hex(lo);compared+=hi-lo
        assert c['architecture']==t['architecture'],'complete architectural state'
        assert t['initial_device_io']==t['device_io']
        if name==names[0]:
            assert t['error']==0 and t['frame']['pc']=='0x9b224'
            assert(r.status,r.stop,r.pending.target,r.pending.return_pc)==(4,0x9b224,0x9b224,0x38644),plain(r)
            assert list(r.pending.arguments)==list(map(number,t['frame']['x'][:8]))
            assert r.callee_sp==number(t['frame']['sp'])
            sites={0x38618,0x38620,0x38628,0x38630,0x3863c}
            assert beats([row for row in c['accesses']if row[1]in sites])==beats([row for row in t['accesses']if row[0]=='w'and row[1]in sites]),'escaped options'
        else:
            assert not r.status and r.returned and r.value==number(t['frame']['x'][0])==0
        reports.append(dict(name=name,status='PASS',original_fetches=sum(fetch(row)for row in t['accesses']),
            stop=hex(r.stop),allocations=r.allocations,record=hex(r.record),stack=hex(r.stack),stack_size=hex(r.stack_size),
            ordered_nonstack_beats=len(aa),full_nonstack_RAM=compared,returned=bool(r.returned)))
    checks=dict(status='PASS_SAME_RESET_CHANNEL_TASK_FACTORY_PREFIX',rows=reports,
        old_ancestor_instructions_replayed=0,foreign_TaskPool_RAM=False,allocation_services=0,
        native_factory_gap='9B224 option-aware invocation remains strict; no callee return supplied')
    save(args.output/'checks.json',checks);print(checks)

def original_words(args,names):
    rows=[]
    for name in names:
        cache=args.output/(name+'-oracle.json')
        if cache.exists():report=load(cache)
        else:
            target,bus,arch,_,_=runtime.restore_checkpoint(args.payload,args.artifact_root,args.output,name+'-target')
            result,observed=runtime.original(bus,arch,target,args.output/(name+'-pcs.gz'))
            report=dict(result=result,observed=observed);save(cache,report)
        rows.append(dict(name=name,**report))
    save(args.output/'original-checks.json',dict(status='PASS_NEW_TASKPOOL_ORIGINAL_WORDS',rows=rows,
        ancestor_instructions_replayed=0))
    print('PASS_NEW_TASKPOOL_ORIGINAL_WORDS',sum(row['result']['instructions']for row in rows))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parent',type=Path,default=Path('../../ane-mmu-runtime-environment-return'))
    p.add_argument('--output',type=Path,default=Path('../../ane-channel-task-factory'))
    p.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    p.add_argument('--artifact-root',type=Path,default=Path('../recovered-artifacts'))
    p.add_argument('--base-map',type=Path,default=Path('../../ane-target-task/dma-map'))
    p.add_argument('--targets-only',action='store_true');p.add_argument('--cached-reference',action='store_true')
    p.add_argument('--oracle-only',action='store_true')
    args=p.parse_args();names=prepare(args)
    if args.oracle_only:original_words(args,names);return
    if not args.cached_reference:run_targets(args,names)
    if not args.targets_only:compare(args,names)

if __name__=='__main__':main()
