"""Compare new A3988/A3AFC C against an explicit list of cached reset stages."""
from __future__ import annotations
import argparse,copy,ctypes as C,json,subprocess
from pathlib import Path
from mmu_runtime_callbacks_check import Memory,load,save,fetch
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed,snapshot,split_writes
from mmu_runtime_callback_vector_check import Result as Allocator
from mmu_runtime_device_dispatch_check import Result as Device
from mmu_runtime_device_chain_check import plain
from mmu_runtime_irq_registration_check import restore_result
from mmu_runtime_thread_check import Reference as ThreadState
from mmu_runtime_scheduler_init_check import PriorityResult
from mmu_runtime_cache_controller_check import Invoke as PriorityInvoke
from mmu_runtime_peripherals import Architecture,FiniteASC
import mmu_runtime_io as io


class Call(C.Structure):
    _fields_=[('pc',U),('target',U),('arguments',U*8),('defined_argument_mask',U),('return_pc',U)]
class Callee(C.Structure):
    _fields_=[(n,U)for n in ('value','stop','missing','width','daif')]+[('status',C.c_uint),('returned',C.c_uint)]
Invoke=C.CFUNCTYPE(C.c_int,C.c_void_p,C.POINTER(Call),C.POINTER(Callee))
class Result(C.Structure):
    _fields_=[('allocator',Allocator),('device',Device),('pending',Call)]+[(n,U)for n in
        ('value','stop','missing','width','daif','table','old_capacity','new_capacity','worker','invokes')]+[
        ('status',C.c_uint),('returned',C.c_uint)]
class ThreadFactory(C.Structure):
    _fields_=[('state',ThreadState),('value',U),('daif',U),('status',C.c_uint),('returned',C.c_uint)]
ThreadRead=C.CFUNCTYPE(U,U,C.c_uint)
ThreadWrite=C.CFUNCTYPE(None,U,U,U,C.c_uint)
ThreadBacked=C.CFUNCTYPE(C.c_int,U,C.c_uint)
class ThreadControl(C.Structure):
    _fields_=[(n,U)for n in ('value','stop','missing','width','daif','thread','target')]+[
        ('status',C.c_uint),('returned',C.c_uint)]


def check(args):
    args.output.mkdir(parents=True,exist_ok=True)
    source=load(args.targets/'source.json');raw=args.payload.read_bytes()
    targets=[load(args.targets/(n+'.json.gz'))for n in args.stages];first,last=targets[0],targets[-1]
    entry=int(first['initial_frame']['pc'],16);assert entry in (0xa3988,0xa3afc)
    rows=[r for target in targets for r in target['accesses']]
    scope_end=len(rows)
    if args.stop_pc is not None:
        end=next(i for i,r in enumerate(rows)if fetch(r)and r[1]==args.stop_pc);rows=rows[:end];scope_end=end
        stop=args.stop_pc
    else:stop=int(last['frame']['pc'],16)
    scoped_events=[];row_base=0
    for target in targets:
        cursor=0;local=target['accesses']
        for event in target['architecture']['events'][len(target['initial_architecture']['events']):]:
            pc=int(event['pc'],16);cursor=next(i for i in range(cursor,len(local))if fetch(local[i])and local[i][1]==pc)+1
            if row_base+cursor-1<scope_end:scoped_events.append(event)
        row_base+=len(local)
    initial_port=first['initial_device_io']['port'];admitted=copy.deepcopy(last['initial_device_io'])
    admitted['port']['position']=initial_port['position'];admitted['port']['transactions']=copy.deepcopy(initial_port['transactions'])
    constants=[]
    for receipt in source.get('peripheral_cold_constants',[]):
        if any(t['initial_frame']==receipt['input_frame']for t in targets):constants.append(copy.deepcopy(receipt))
    experiment=dict(hypothesis='the actual A3988 caller executes its real command20 method and protected72-byte table producer using the same reset heap and architecture',
        stages=args.stages,entry=hex(entry),scope_stop=hex(stop),initial_frame=first['initial_frame'],
        initial_architecture=first['initial_architecture'],initial_device_io=first['initial_device_io'],
        explicit_cold_file_inputs=constants,Device_admission=admitted,
        undefined_GPRs='only function ABI arguments and caller return are defined; this C API does not construct a NativeFrame',
        RAM_input='only earliest initial RAM, current payload backing and listed cold-file receipts; final native RAM is comparison-only',
        guest_instructions=0,Unicorn_runs=0,parent_guest_replay=0,foreign_RAM_imported=0,
        allocation_return_services=0,callee_write_replay=0)
    save(args.output/'experiment.json',experiment)
    memory=Memory(first,source,raw)
    for receipt in constants:
        address=int(receipt['PA'],16);data=bytes.fromhex(receipt['data'])
        assert len(data)==receipt['size'] and raw[int(receipt['fileoff'],16):int(receipt['fileoff'],16)+len(data)]==data
        assert not any(a<=address<a+len(b)for a,b in memory.blocks),'input is a newly admitted slot'
        memory.blocks.append((address,bytearray(data)))
    memory.blocks.sort()
    initial_ram=snapshot(memory)
    expected=[r for r in rows if r[0]=='w'and not memory.stack(r[2])]
    compressed(args.output/'input-target.json.gz',dict(**experiment,initial_ram=initial_ram,
        original_scope_accesses=rows,original_nonstack_writes=expected,later_frame=last['frame']))
    cdir=Path(__file__).parent;library=args.output/'service-table.so'
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[str(cdir/n)for n in
        ('mmu_runtime_service_table.c','mmu_runtime_timer.c','mmu_runtime_device_dispatch.c','mmu_runtime_device.c')]
    if args.factory:command.append(str(cdir/'mmu_runtime_thread.c'))
    if args.lifecycle:command.append(str(cdir/'mmu_runtime_scheduler_init.c'))
    command+=['-o',str(library)]
    if not args.cached:
        built=subprocess.run(command,text=True,capture_output=True);(args.output/'build.log').write_text(built.stdout+built.stderr)
        assert not built.returncode,built.stderr
    lib=C.CDLL(str(library.resolve()));lib.runtime_service_table_reference.argtypes=[C.POINTER(Bus),U,U,U,U,Invoke,C.c_void_p,C.POINTER(Result)]
    if args.factory:
        lib.runtime_thread_factory_reference.argtypes=[C.POINTER(U),U,U,U,U,ThreadRead,ThreadWrite,ThreadBacked,C.POINTER(ThreadFactory)]
        if args.factory_architecture:
            lib.runtime_thread_factory_with_architecture.argtypes=[C.POINTER(U),U,U,U,U,ThreadRead,ThreadWrite,ThreadBacked,Action,C.c_void_p,C.POINTER(ThreadFactory)]
    if args.lifecycle:
        lib.runtime_scheduler_priority.argtypes=[C.POINTER(Bus),U,U,U,U,PriorityInvoke,C.c_void_p,C.POINTER(PriorityResult)]
        lib.runtime_thread_control_reference.argtypes=[U,U,U,U,U,ThreadRead,ThreadWrite,ThreadBacked,Action,C.c_void_p,C.POINTER(ThreadControl)]
    architecture=Architecture(source['words']);architecture.restore(first['initial_architecture']);memory.arch=architecture;architecture.bus=memory
    # A later independent counter admission supplies only its declared future
    # samples; retain the original position/transactions from this input.
    counters=last['initial_architecture']['inputs'].get('counter_observations')
    if counters is not None:
        counters=copy.deepcopy(counters);original=architecture.inputs.get('counter_observations')
        counters['position']=original['position']if original else 0
        counters['transactions']=copy.deepcopy(original['transactions'])if original else []
        architecture.inputs['counter_observations']=counters
    memory.pc=0;memory.code={};memory.accesses=[];memory.walk_count=0;memory.mmio_writes=[]
    io.restore(memory,admitted,FiniteASC)
    writes=[];actions=[];strict=[];errors=[];invokes=[];factories=[];priorities=[];controls=[]
    @Read
    def read(_,pc,address,width,out):
        memory.pc=pc
        try:out[0]=int.from_bytes(memory.read(address,width),'little');return 1
        except KeyError as exc:strict.append(dict(kind='read',pc=hex(pc),address=hex(address),width=width,reason=str(exc)));return 0
        except Exception as exc:errors.append(['read',str(exc)]);return 0
    @Read
    def physical(_,pc,address,width,out):
        try:out[0]=int.from_bytes(memory.physical(address,width),'little');return 1
        except Exception as exc:errors.append(['physical',str(exc)]);return 0
    @Write
    def write(_,pc,address,width,value):
        memory.pc=pc
        try:
            data=value.to_bytes(width,'little');memory.write(address,data)
            writes.append(['w',pc,address,width,data.hex()]);return 1
        except KeyError as exc:strict.append(dict(kind='write',pc=hex(pc),address=hex(address),width=width,reason=str(exc)));return 0
        except Exception as exc:errors.append(['write',str(exc)]);return 0
    @Action
    def action(_,kind,pc,operand,out):
        try:
            word=architecture.sites[pc][0]
            if kind==8:assert word==operand
            elif kind not in (1,2):raise KeyError(('unsupported service-table architecture operation',kind))
            value=architecture.operation(pc,word,0,0)
            actions.append(dict(kind=kind,pc=hex(pc),operand=hex(operand),result=hex(value)))
            out[0]=value;return 1
        except KeyError as exc:strict.append(dict(kind='action',pc=hex(pc),address=hex(operand),width=0,reason=str(exc)));return 0
        except Exception as exc:errors.append(['action',str(exc)]);return 0
    @Invoke
    def invoke(_,call,out):
        call=call.contents;invokes.append(plain(call));out[0].stop=call.target
        out[0].daif=architecture.values['daif'];out[0].status=4
        if args.factory and call.target==0x9b200 or args.lifecycle and call.target==0x9bc20:
            @ThreadRead
            def thread_read(address,width):
                try:return int.from_bytes(memory.read(address,width),'little')
                except Exception as exc:errors.append(['thread read',str(exc)]);return 0
            @ThreadWrite
            def thread_write(address,low,high,width):
                data=(low|(high<<64)).to_bytes(16,'little')[:width]
                for offset in range(0,width,8):
                    part=data[offset:offset+8]
                    if not write(None,0,address+offset,len(part),int.from_bytes(part,'little')):
                        errors.append(['thread write after backing check',hex(address)]);return
            @ThreadBacked
            def thread_backed(address,width):
                try:memory.read(address,width);return 1
                except KeyError:return 0
            currentel=architecture.values.get('currentel',architecture.inputs.get('currentel'))
            spsel=architecture.values.get('spsel',architecture.inputs.get('spsel'))
            assert type(currentel)is int and type(spsel)is int,'same-Bus architecture bank required'
            if call.target==0x9bc20:
                control=ThreadControl();status=lib.runtime_thread_control_reference(*call.arguments[:3],call.return_pc,
                    architecture.values['daif'],thread_read,thread_write,thread_backed,action,None,C.byref(control))
                controls.append(dict(call=plain(call),status=status,result=plain(control)))
                out[0].value=control.value;out[0].daif=control.daif;out[0].stop=control.stop
                out[0].missing=control.missing;out[0].width=control.width
                out[0].status=1 if status==100 else 3 if status in(103,104)else status
                out[0].returned=control.returned;architecture.values['daif']=control.daif
                return int(control.returned and not status)
            factory=ThreadFactory();arguments=(U*6)(*call.arguments[:6])
            function=lib.runtime_thread_factory_with_architecture if args.factory_architecture else lib.runtime_thread_factory_reference
            values=[arguments,call.return_pc,currentel,spsel,architecture.values['daif'],thread_read,thread_write,thread_backed]
            if args.factory_architecture:values.extend((action,None))
            status=function(*values,C.byref(factory))
            factories.append(dict(call=plain(call),status=status,result=plain(factory)))
            out[0].value=factory.value;out[0].daif=factory.daif;out[0].stop=factory.state.stop
            out[0].missing=factory.state.missing;out[0].width=factory.state.missing_size
            out[0].status=1 if status==100 else 3 if status in(103,104)else status
            out[0].returned=factory.returned;architecture.values['daif']=factory.daif
            if factory.state.tpidrro:architecture.values['tpidrro_el0']=factory.state.tpidrro
            return int(factory.returned and not status)
        if args.lifecycle and call.target==0x9c150:
            @PriorityInvoke
            def priority_invoke(_,subcall,subout):
                subout[0].status=4;subout[0].stop=subcall.contents.target;return 0
            priority=PriorityResult();status=lib.runtime_scheduler_priority(C.byref(bus),call.arguments[0],call.arguments[1],
                call.return_pc,architecture.values['daif'],priority_invoke,None,C.byref(priority))
            priorities.append(dict(call=plain(call),status=status,result=plain(priority)))
            for field in ('value','stop','missing','width','status','returned'):setattr(out[0],field,getattr(priority.core,field))
            out[0].daif=priority.daif;architecture.values['daif']=priority.daif
            return int(priority.core.returned and not status)
        return 0
    bus=Bus(None,read,physical,write,action);result=Result();f=first['initial_frame']
    if args.cached:
        observed=load(args.output/'C-observed.json.gz');status=observed['status'];restore_result(result,observed['result'])
        writes,actions,strict,errors,invokes=(observed[k]for k in ('writes','actions','strict','errors','invokes'))
        factories=observed.get('factories',[])
        priorities=observed.get('priorities',[]);controls=observed.get('controls',[])
        memory.blocks=[(int(r['address'],16),bytearray.fromhex(r['data']))for r in observed['final_ram']]
        architecture.restore(observed['architecture']);io.restore(memory,observed['device_io'],FiniteASC)
    else:
        status=lib.runtime_service_table_reference(C.byref(bus),entry,int(f['x'][0],16),int(f['x'][30],16),
            architecture.values['daif'],invoke,None,C.byref(result))
        compressed(args.output/'C-observed.json.gz',dict(status=status,result=plain(result),writes=writes,actions=actions,
            strict=strict,errors=errors,invokes=invokes,factories=factories,priorities=priorities,controls=controls,
            final_ram=snapshot(memory),architecture=architecture.state(),device_io=memory.device_io.state()))
    assert not errors,errors
    assert result.stop==stop,(plain(result),hex(stop))
    actual=[r for r in writes if not memory.stack(r[2])];canonical=split_writes(expected)
    assert len(actual)==len(canonical),('store count',len(actual),len(canonical))
    for i,(a,b)in enumerate(zip(actual,canonical,strict=True)):
        assert a[2:]==b[2:],('ordered store',i,a,b)
        heap_site=0x9a17c<=b[1]<0x9a4bc or 0x9baa8<=b[1]<0x9bb30 or 0x9b964<=b[1]<0x9b980
        factory_site=args.factory and any(lo<=b[1]<hi for lo,hi in ((0x9b170,0x9b6c0),(0x93558,0x936c0),
            (0x96850,0x96900),(0x9f6f4,0x9f7ac),(0xa0224,0xa0310),(0x9bccc,0x9bdfc)))
        assert a[1]==b[1]or a[1]==0 and(heap_site or factory_site),('store PC',i,a,b)
    oracle=Memory(first,source,raw);oracle.blocks=[(int(r['address'],16),bytearray.fromhex(r['data']))for r in initial_ram]
    for row in expected:
        request=memory.device_io.request(row[2],row[3],'w')
        if request is None:oracle.write(row[2],bytes.fromhex(row[4]))
    compared=0
    for (a,data),(b,wanted)in zip(memory.blocks,oracle.blocks,strict=True):
        assert a==b
        if memory.stack(a):continue
        assert data==wanted,('complete scoped nonstack RAM',hex(a));compared+=len(data)
    if args.stop_pc is None:
        assert result.missing==int(last['detail'],16)if last['error']in(1,4)else not result.missing
        assert memory.device_io.state()==last['device_io']
        assert architecture.values==last['architecture']['values']
        assert architecture.inputs==last['architecture']['inputs']
        assert architecture.domain.state()==last['architecture']['translation_domain']
        if args.factory_architecture:assert architecture.events==last['architecture']['events']
    elif args.lifecycle:
        assert result.returned and result.value==0 and not strict,plain(result)
        assert architecture.events==first['initial_architecture']['events']+scoped_events
        # Last stage's prefix has only two IRQ-disable read/set pairs. Its
        # later DAIF bank changes are outside A3988's return scope.
        final_events=scoped_events[-4:]
        assert [e['pc']for e in final_events]==['0x9466c','0x94670']*2
        assert architecture.values==last['initial_architecture']['values']
        assert architecture.inputs==last['initial_architecture']['inputs']
        assert architecture.domain.state()==last['initial_architecture']['translation_domain']
        assert memory.device_io.state()==last['initial_device_io']
    if stop==0x9b200:
        assert result.pending.target==stop and result.pending.defined_argument_mask==63
        assert list(result.pending.arguments)[:6]==[int(v,16)for v in last['frame']['x'][:6]]
        assert result.pending.return_pc==int(last['frame']['x'][30],16)
    report=dict(status='PASS_CACHED_SERVICE_TABLE_SCOPE',entry=hex(entry),stop=hex(stop),C_status=status,
        C_result=plain(result),nonstack_RAM_bytes=compared,ordered_nonstack_writes=len(actual),
        Device_position=memory.device_io.port.state()['position'],architecture_actions=len(actions),
        strict=strict,external_calls=invokes,cold_file_input_bytes=sum(r['size']for r in constants),
        factories=factories,priorities=priorities,controls=controls,complete_architecture_events_equal=bool(args.factory_architecture),
        guest_instructions=0,Unicorn_runs=0,parent_guest_replay=0,allocation_return_services=0,
        callee_write_replay=0,target_saved_before_compare=True)
    save(args.output/'checks.json',report);print(json.dumps(report,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name,value in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
                       ('targets','../../ane-mmu-runtime-peripherals'),('output','../../ane-mmu-runtime-service-table')]:
        p.add_argument('--'+name,type=Path,default=Path(value))
    p.add_argument('--stages',nargs='+',required=True,help='exact saved stage basenames; no guest execution')
    p.add_argument('--stop-pc',type=lambda s:int(s,0));p.add_argument('--cached',action='store_true')
    p.add_argument('--factory',action='store_true',help='link actual generic9B200 C using this input\'s explicit EL1t bank')
    p.add_argument('--factory-architecture',action='store_true',help='link factory operations at the real C execution points')
    p.add_argument('--lifecycle',action='store_true',help='link actual priority andcommand9; enables factory architecture')
    args=p.parse_args()
    if args.lifecycle:args.factory=args.factory_architecture=True
    check(args)
