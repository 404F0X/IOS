"""C mailbox initializer against saved same-reset targets; no guest runner."""
from __future__ import annotations
import argparse,copy,ctypes as C,json,subprocess
from pathlib import Path
from mmu_runtime_callbacks_check import Memory,load,save,fetch
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed,snapshot,split_writes
from mmu_runtime_device_chain_check import plain
from mmu_runtime_irq_controller_check import Result as ControllerResult
from mmu_runtime_irq_registration_check import Result as IRQResult,EnableFrame,restore_result
from mmu_at import translate_s1e1r
from mmu_tlbi import Domain
from mmu_runtime_peripherals import FiniteASC
import mmu_runtime_io as io

class Call(C.Structure):
    _fields_=[('pc',U),('target',U),('arguments',U*4),('defined_argument_mask',U),('return_pc',U)]
class Callee(C.Structure):
    _fields_=[(n,U)for n in ('value','stop','missing','width')]+[('status',C.c_uint),('returned',C.c_uint)]
Invoke=C.CFUNCTYPE(C.c_int,C.c_void_p,C.POINTER(Call),C.POINTER(Callee))
class Result(C.Structure):
    _fields_=[('services',ControllerResult),('irq',IRQResult),('pending',Call)]+[(n,U)for n in
        ('value','stop','missing','width','daif','mapper_calls','irq_calls','irq_allocations','invokes')]+[('status',C.c_uint),('returned',C.c_uint)]
class ResumeResult(C.Structure):
    _fields_=[('chain',Result),('retained_enable',IRQResult),('caller_frame',EnableFrame)]

def check(args):
    args.output.mkdir(parents=True,exist_ok=True)
    source=load(args.targets/'source.json');raw=args.payload.read_bytes()
    names=['actual-finite-device-caller-'+n for n in ('12-code-97b84','13-code-98124','14-code-98280','15-mailbox-write-a56e4')]
    targets=[load(args.targets/(n+'.json.gz'))for n in names];initial,target=targets[0],targets[-1]
    rows=[r for t in targets for r in t['accesses']]
    memory=Memory(initial,source,raw);expected=[r for r in rows if r[0]=='w'and not memory.stack(r[2])]
    admitted_io=copy.deepcopy(initial['initial_device_io'])
    admitted_io['port']['mailbox_initial_write']=copy.deepcopy(target['initial_device_io']['port']['mailbox_initial_write'])
    experiment=dict(hypothesis='actual97B84 command1 tail-calls98124, the real C mapper reuses its own region, initializes mailbox layout, issues its independently admitted write and executes actual IRQ registrations/heap allocations before the next unknown Device read',
        stages=names,scope='97B84 command1 through strict97ACC at the newA94 address',initial_frame=initial['initial_frame'],
        initial_architecture=initial['initial_architecture'],initial_device_io=initial['initial_device_io'],
        memory_ABI='only saved initial same-Bus RAM and payload file backing; actual stage15 mailbox_initial_write admission added to original49-transaction port; no added read',
        Device_input=admitted_io,native_missing_write_frame=targets[-2]['frame'],
        external_call_ABI='actual IRQ registration/enable use their existing C algorithms; other unresolved external functions strict, no successful invoke service',
        native_strict_frame=target['frame'],native_error=target['error'],native_detail=target['detail'],
        new_guest_instructions=0,Unicorn_runs=0,parent_guest_replay=0,new_RAM_inputs=0,allocation_return_services=0,callee_write_replay=0)
    save(args.output/'experiment.json',experiment)
    compressed(args.output/'input-target.json.gz',dict(**experiment,initial_ram=initial['initial_ram'],
        original_scope_accesses=rows,original_nonstack_writes=expected,target_ram=target['ram_overlay']))
    cdir=Path(__file__).parent
    if not args.cached:
        command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[str(cdir/n)for n in
            ('mmu_runtime_mailbox_controller.c','mmu_runtime_device_mapper.c')]+['-o',str(args.output/'mailbox.so')]
        built=subprocess.run(command,text=True,capture_output=True);(args.output/'build.log').write_text(built.stdout+built.stderr)
        assert built.returncode==0,built.stderr
    lib=C.CDLL(str((args.output/'mailbox.so').resolve()))
    lib.runtime_mailbox_controller.argtypes=[C.POINTER(Bus),C.POINTER(U),U,U,U,U,Invoke,C.c_void_p,C.POINTER(Result)]
    memory.arch.inputs=copy.deepcopy(initial['initial_architecture']['inputs'])
    memory.arch.domain=domain=Domain.restore(initial['initial_architecture']['translation_domain'])
    memory.pc=0;memory.code={};memory.accesses=[];memory.walk_count=0;memory.mmio_writes=[]
    io.restore(memory,admitted_io,FiniteASC)
    writes=[];actions=[];strict=[];errors=[];invokes=[]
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
            data=int(value).to_bytes(width,'little');memory.write(address,data);writes.append(['w',pc,address,width,data.hex()]);return 1
        except KeyError as exc:strict.append(dict(kind='write',pc=hex(pc),address=hex(address),width=width,reason=str(exc)));return 0
        except Exception as exc:errors.append(['write',str(exc)]);return 0
    @Action
    def action(_,kind,pc,operand,out):
        try:
            value=0
            if kind==1:memory.arch.values['daif']|=operand<<6
            elif kind==2:memory.arch.values['daif']&=~(operand<<6)
            elif kind==3:domain.dsb('sy')
            elif kind==4:domain.isb()
            elif kind==5:value=translate_s1e1r(memory,memory.arch,operand);memory.arch.values['par_el1']=value
            elif kind==6:domain.vmalle1is(pc)
            elif kind==7:domain.vaale1is(operand,pc)
            else:raise KeyError(('unsupported architecture operation',kind))
            actions.append(dict(kind=kind,pc=hex(pc),operand=hex(operand),result=hex(value)));out[0]=value;return 1
        except KeyError as exc:strict.append(dict(kind='action',pc=hex(pc),address=hex(operand),width=0,reason=str(exc)));return 0
        except Exception as exc:errors.append(['action',str(exc)]);return 0
    @Invoke
    def invoke(_,call,out):
        invokes.append(plain(call.contents));out[0].status=4;out[0].stop=call[0].target;return 0
    bus=Bus(None,read,physical,write,action);result=Result()
    registers=(U*31)(*(int(x,16)for x in initial['initial_frame']['x']));bank=memory.arch.values
    if args.cached:
        observed=load(args.output/'C-observed.json.gz');status=observed['status'];restore_result(result,observed['result'])
        writes,actions,strict,errors,invokes=(observed[k]for k in ('writes','architecture_actions','strict','errors','invokes'))
        memory.blocks=[(int(r['address'],16),bytearray.fromhex(r['data']))for r in observed['final_ram']]
        memory.arch.values=copy.deepcopy(observed['architecture_values'])
        memory.arch.domain=domain=Domain.restore(observed['translation_domain']);io.restore(memory,observed['device_io'],FiniteASC)
        memory.accesses=copy.deepcopy(observed['Device_accesses']);memory.mmio_writes=copy.deepcopy(observed['Device_writes'])
    else:
        status=lib.runtime_mailbox_controller(C.byref(bus),registers,0x97b84,bank['ttbr0_el1'],bank['daif'],0,invoke,None,C.byref(result))
        observed=dict(status=status,result=plain(result),writes=writes,architecture_actions=actions,strict=strict,errors=errors,invokes=invokes,
            final_ram=snapshot(memory),architecture_values=memory.arch.values,translation_domain=domain.state(),device_io=memory.device_io.state(),
            Device_accesses=memory.accesses,Device_writes=memory.mmio_writes)
        compressed(args.output/'C-observed.json.gz',observed)
    assert not errors and not invokes,(errors,invokes)
    assert(status,result.stop,result.missing,result.width,result.returned)==(1,0x97acc,0x2e0000a94,4,0),plain(result)
    assert result.mapper_calls==1 and result.services.mapper.reused==1 and result.services.mapper.value==0x2e0004000
    assert result.irq_calls==3 and result.irq_allocations==6 and result.services.allocation_count==0,plain(result)
    canonical=split_writes(expected);assert len(writes)==len(canonical),(len(writes),len(canonical))
    for i,(actual,wanted)in enumerate(zip(writes,canonical,strict=True)):
        assert actual[2:]==wanted[2:],('ordered store',i,actual,wanted)
        heap_site=0x9a17c<=wanted[1]<0x9a4bc or 0x9baa8<=wanted[1]<0x9bb30 or 0x9b964<=wanted[1]<0x9b980
        assert actual[1]==wanted[1]or actual[1]==0 and heap_site,('store PC',i,actual,wanted)
    finals={int(r['address'],16):bytes.fromhex(r['data'])for r in target['ram_overlay']};compared=0
    for base,block in memory.blocks:
        if any(a<=base and base+len(block)<=b for a,b,_ in memory.stacks):continue
        assert bytes(block)==finals[base],('complete nonstack RAM',hex(base));compared+=len(block)
    assert compared==6348464,compared
    assert memory.arch.values==target['architecture']['values']
    assert domain.state()==target['architecture']['translation_domain']
    assert memory.device_io.state()==target['device_io']
    assert [list(r)for r in memory.accesses]==[
        next(r for r in rows if r[0]=='w'and r[1]==0xa56e4),['fault',0x97acc,0x2e0000a94,4]]
    assert len(memory.mmio_writes)==1
    assert len(strict)==1 and strict[0]['kind']=='read'and strict[0]['pc']=='0x97acc',strict
    request=memory.device_io.request(result.missing,4,'r')
    assert request['PA']==0x501600a94 and request['MAIR']==0
    def field(offset,width=4):return int.from_bytes(memory.read(registers[0]+offset,width),'little')
    fields={hex(o):hex(field(o,n))for o,n in [(8,8),(0x10,8),(0x18,1),(0x20,8),(0xa0,8),(0xa8,4),(0xac,4),(0xb0,4),(0xb4,4),(0xb8,4),(0xbc,4),(0xc0,4),(0xc4,4),(0xc8,1),(0xcc,4),(0xd0,8),(0xd8,4)]}
    assert [field(o)for o in (0xa8,0xac,0xb0,0xb4,0xb8,0xbc,0xc0,0xc4)]==[0x100,0x108,0x110,0x800,0x810,1,0x10,0x11]
    report=dict(status='PASS_CACHED_MAILBOX_COMMAND1_REAL_MAPPER_IRQ_CHAIN',entry='0x97b84',receiver=hex(registers[0]),
        native_stop=target['frame']['pc'],C_stop=hex(result.stop),missing_VA=hex(result.missing),missing_PA=hex(request['PA']),
        admitted_write32='0x11',mapper_calls=result.mapper_calls,mapper_reused=result.services.mapper.reused,
        IRQ_calls=result.irq_calls,IRQ_real_heap_allocations=result.irq_allocations,
        ordered_nonstack_stores=len(expected),canonical_C_stores=len(writes),complete_nonstack_RAM_bytes=compared,
        complete_architecture_bank=True,complete_translation_domain=True,architecture_actions=len(actions),
        Device_transactions=memory.device_io.port.state()['position'],Device_reads_supplied=0,Device_writes=len(memory.mmio_writes),
        produced_object_fields=fields,cached_original_instructions=sum(fetch(r)for r in rows),
        executed_C_scope='command1,98124 layout,actual IRQ40001/100A5 registrations,100A5 enable through unknown Device read;98480 and later init tail not exercised',
        new_guest_instructions=0,Unicorn_runs=0,parent_guest_replay=0,new_RAM_inputs=0,allocation_return_services=0,callee_write_replay=0)
    save(args.output/'checks.json',report);print(json.dumps(report))

def check_resume(args):
    """Only the new retained97ACC successor; the earlier C chain is not run."""
    args.output.mkdir(parents=True,exist_ok=True)
    source=load(args.targets/'source.json');raw=args.payload.read_bytes()
    name=args.resume_target.removesuffix('.json.gz')
    target=load(args.targets/(name+'.json.gz'));f=target['initial_frame'];rows=target['accesses']
    return_pc=int(f['x'][30],16);final_tail=return_pc==0x981f8
    assert return_pc in (0x981c8,0x981f8)
    sync_tail=args.sync_tail
    assert not sync_tail or final_tail
    prefix='sync-tail'if sync_tail else'resume-final'if final_tail else'resume'
    def artifact(suffix):return args.output/(prefix+'-'+suffix)
    memory=Memory(target,source,raw);expected=[r for r in rows if r[0]=='w'and not memory.stack(r[2])]
    scope_tail=None
    if sync_tail:
        scope_tail=load(args.targets/'actual-finite-device-caller-18-code-9a97c.json.gz')
        end=next(i for i,r in enumerate(scope_tail['accesses'])if fetch(r)and r[1]==0x9e534)
        rows=rows+scope_tail['accesses'][:end]
        expected=[r for r in rows if r[0]=='w'and not memory.stack(r[2])]
    experiment=dict(hypothesis='the retained97ACC instruction continuation consumes an independent read0 and writes its actual mask, then only the actual remaining mailbox caller suffix executes to its next strict boundary',
        stage=name,scope='retained97ACC -> actual RET'+hex(return_pc)+' -> remaining mailbox suffix -> next native strict boundary',
        initial_frame=f,initial_architecture=target['initial_architecture'],initial_device_io=target['initial_device_io'],
        retained_object_source='actual live X19 from98124 caller, not a newly assigned receiver',
        native_strict_frame=target['frame'],native_error=target['error'],native_detail=target['detail'],
        ABI='same-Bus memory/physical/architecture and independently declared finite Device transaction input; no allocation/callee return services',
        Frame_scope='all31 GPR/SP/PC/NZCV through retained enable RET; source-level callee ABI thereafter, no fabricated final full-CPU Frame',
        new_guest_instructions=0,Unicorn_runs=0,parent_guest_replay=0,mapper_replay=0,earlier_registration_replay=0,new_RAM_inputs=0)
    if sync_tail:
        experiment.update(hypothesis='the retained second97ACC continuation calls the real C9A97C signal/post algorithm, produces CAS(0,1) on its own object and completes the first mailbox initializer',
            scope='stage17 retained97ACC through stage18 actual return9E534, excluding the later second mailbox',
            stages=[name,'actual-finite-device-caller-18-code-9a97c'],
            sync_execution_profile=dict(name='RUNTIME_SYNC_SERIALIZED_SINGLE_PE',value=1,native=False,
                source='existing explicit serialized single-PE C composition; no concurrent writer between CAS read/write'),
            native_strict_frame=None,native_error=None,native_detail=None,
            later_target_stop=scope_tail['frame']['pc'],scope_return='0x9e534')
    save(artifact('experiment.json'),experiment)
    compressed(artifact('input-target.json.gz'),dict(**experiment,initial_ram=target['initial_ram'],
        original_scope_accesses=rows,original_nonstack_writes=expected,target_ram=None if sync_tail else target['ram_overlay'],
        RAM_oracle='initial own-Bus bytes plus only original nonstack writes inside the saved return boundary'if sync_tail else'complete native final nonstack RAM'))
    cdir=Path(__file__).parent
    if not args.cached:
        sources=['mmu_runtime_mailbox_controller.c','mmu_runtime_device_mapper.c']+(['mmu_runtime_sync.c']if sync_tail else[])
        command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[str(cdir/n)for n in sources]+['-o',str(artifact('model.so'))]
        built=subprocess.run(command,text=True,capture_output=True);artifact('build.log').write_text(built.stdout+built.stderr)
        assert built.returncode==0,built.stderr
    library=artifact('model.so')
    if args.cached and not library.exists()and not final_tail:library=args.output/'resume.so'
    lib=C.CDLL(str(library.resolve()))
    lib.runtime_mailbox_controller_resume97acc.argtypes=[C.POINTER(Bus),C.POINTER(EnableFrame),U,U,Invoke,C.c_void_p,C.POINTER(ResumeResult)]
    if sync_tail:
        from mmu_runtime_sync_check import Result as SyncResult
        lib.runtime_sync_reference.argtypes=[C.POINTER(Bus),U,U,U,C.c_uint,C.POINTER(SyncResult)]
    memory.arch.inputs=copy.deepcopy(target['initial_architecture']['inputs'])
    memory.arch.domain=domain=Domain.restore(target['initial_architecture']['translation_domain'])
    memory.pc=0;memory.code={};memory.accesses=[];memory.walk_count=0;memory.mmio_writes=[]
    io.restore(memory,target['initial_device_io'],FiniteASC)
    writes=[];actions=[];strict=[];errors=[];invokes=[];sync_calls=[]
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
            data=int(value).to_bytes(width,'little');memory.write(address,data);writes.append(['w',pc,address,width,data.hex()]);return 1
        except KeyError as exc:strict.append(dict(kind='write',pc=hex(pc),address=hex(address),width=width,reason=str(exc)));return 0
        except Exception as exc:errors.append(['write',str(exc)]);return 0
    @Action
    def action(_,kind,pc,operand,out):
        try:
            if kind==1:memory.arch.values['daif']|=operand<<6
            elif kind==2:memory.arch.values['daif']&=~(operand<<6)
            else:raise KeyError(('unexpected continuation architecture action',kind))
            actions.append(dict(kind=kind,pc=hex(pc),operand=hex(operand),result='0x0'));out[0]=0;return 1
        except KeyError as exc:strict.append(dict(kind='action',pc=hex(pc),address=hex(operand),width=0,reason=str(exc)));return 0
    @Invoke
    def invoke(_,call,out):
        invokes.append(plain(call.contents))
        if sync_tail and call[0].target==0x9a97c:
            result=SyncResult()
            status=lib.runtime_sync_reference(C.byref(bus),call[0].arguments[0],call[0].return_pc,memory.arch.values['daif'],1,C.byref(result))
            sync_calls.append(dict(call=plain(call.contents),execution_profile=1,status=status,result=plain(result)))
            for field in ('value','stop','missing','width','status','returned'):setattr(out[0],field,getattr(result,field))
            return int(status==0 and result.returned)
        out[0].status=4;out[0].stop=call[0].target;return 0
    frame=EnableFrame((U*31)(*(int(x,16)for x in f['x'])),int(f['sp'],16),int(f['pc'],16),int(f['nzcv'],16))
    original_frame=plain(frame);bus=Bus(None,read,physical,write,action);result=ResumeResult();bank=memory.arch.values
    if args.cached:
        observed=load(artifact('C-observed.json.gz'));status=observed['status']
        restore_result(result,observed['result']);restore_result(frame,observed['frame'])
        writes,actions,strict,errors,invokes=(observed[k]for k in ('writes','architecture_actions','strict','errors','invokes'))
        sync_calls=observed.get('sync_calls',[])
        memory.blocks=[(int(r['address'],16),bytearray.fromhex(r['data']))for r in observed['final_ram']]
        memory.arch.values=copy.deepcopy(observed['architecture_values'])
        memory.arch.domain=domain=Domain.restore(observed['translation_domain']);io.restore(memory,observed['device_io'],FiniteASC)
        memory.accesses=copy.deepcopy(observed['Device_accesses']);memory.mmio_writes=copy.deepcopy(observed['Device_writes'])
    else:
        status=lib.runtime_mailbox_controller_resume97acc(C.byref(bus),C.byref(frame),bank['ttbr0_el1'],bank['daif'],invoke,None,C.byref(result))
        compressed(artifact('C-observed.json.gz'),dict(status=status,result=plain(result),frame=plain(frame),
            writes=writes,architecture_actions=actions,strict=strict,errors=errors,invokes=invokes,sync_calls=sync_calls,final_ram=snapshot(memory),
            architecture_values=memory.arch.values,translation_domain=domain.state(),device_io=memory.device_io.state(),
            Device_accesses=memory.accesses,Device_writes=memory.mmio_writes))
    chain=result.chain
    assert not errors,errors
    if final_tail:
        wanted=(0,0x9e534,0,0,1)if sync_tail else(4,0x9a97c,0,0,0)
        assert(status,chain.stop,chain.missing,chain.width,chain.returned)==wanted,plain(result)
        assert len(invokes)==1 and invokes[0]==dict(pc=0x98234,target=0x9a97c,arguments=[frame.x[19]+0xa0,0,0,0],defined_argument_mask=1,return_pc=0x98238),invokes
        assert chain.mapper_calls==0 and chain.irq_calls==0 and chain.irq_allocations==0
        if sync_tail:
            assert chain.value==0 and len(sync_calls)==1
            sync_result=sync_calls[0]['result']
            assert(sync_result['status'],sync_result['returned'],sync_result['observed'],sync_result['desired'],sync_result['cas_stored'],sync_result['value'],sync_result['stop'])==(0,1,0,1,1,0x20001,0x98238)
    else:
        assert not invokes,invokes
        assert(status,chain.stop,chain.missing,chain.width,chain.returned)==(1,0x97acc,0x2e0000a94,4,0),plain(result)
        assert chain.mapper_calls==0 and chain.irq_calls==2 and chain.irq_allocations==3
        assert chain.pending.arguments[1]==0x100a6 and chain.pending.return_pc==0x981f8
    assert result.retained_enable.returned==1 and result.retained_enable.value==1 and result.retained_enable.stop==return_pc
    assert result.retained_enable.services.allocation_count==0 and result.retained_enable.lookups==0
    assert chain.services.allocation_count==0
    expected_frame=copy.deepcopy(original_frame);expected_frame['x'][0]=expected_frame['x'][8]=1
    expected_frame['nzcv']=4;expected_frame['pc']=return_pc
    assert plain(frame)==plain(result.caller_frame)==expected_frame,('retained GPR/SP/NZCV',plain(frame),expected_frame)
    end=next(i for i,r in enumerate(rows)if fetch(r)and r[1]==return_pc)
    assert[hex(r[1])for r in rows[:end]if fetch(r)]==['0x97acc','0x97ad0','0x97ad4','0x97ad8','0x97ae8','0x97aec','0x97afc','0x97b00']
    canonical=split_writes(expected);assert len(writes)==len(canonical),(len(writes),len(canonical))
    for i,(actual,wanted)in enumerate(zip(writes,canonical,strict=True)):
        assert actual[2:]==wanted[2:],('ordered store',i,actual,wanted)
        heap_site=0x9a17c<=wanted[1]<0x9a4bc or 0x9baa8<=wanted[1]<0x9bb30 or 0x9b964<=wanted[1]<0x9b980
        assert actual[1]==wanted[1]or actual[1]==0 and heap_site,('store PC',i,actual,wanted)
    if sync_tail:
        oracle=Memory(target,source,raw)
        for row in expected:
            if row[2]!=0x2e0000a94:oracle.write(row[2],bytes.fromhex(row[4]))
        finals={base:bytes(block)for base,block in oracle.blocks}
    else:finals={int(r['address'],16):bytes.fromhex(r['data'])for r in target['ram_overlay']}
    compared=0
    for base,block in memory.blocks:
        if any(a<=base and base+len(block)<=b for a,b,_ in memory.stacks):continue
        assert bytes(block)==finals[base],('complete nonstack RAM',hex(base));compared+=len(block)
    assert compared==6348464 and memory.arch.values==target['architecture']['values']
    assert domain.state()==target['architecture']['translation_domain']
    assert memory.device_io.state()==target['device_io']
    read_row=next(r for r in rows if r[0]=='r'and r[1]==0x97acc and r[3]==4 and not fetch(r))
    write_row=next(r for r in rows if r[0]=='w'and r[1]==0x97ae8)
    assert read_row[4]=='00000000'and write_row[4]==('40000000'if final_tail else'20000000')
    assert[list(r)for r in memory.accesses]==[read_row,write_row]+([]if final_tail else[['fault',0x97acc,0x2e0000a94,4]])
    assert len(memory.mmio_writes)==1
    assert not strict if final_tail else len(strict)==1 and strict[0]['kind']=='read'
    events=target['architecture']['events'][len(target['initial_architecture']['events']):]
    expected_actions=[dict(kind=1,pc=e['pc'],operand=e['value'],result='0x0')for e in events if e['mnemonic']=='msr']
    assert actions==expected_actions
    if final_tail and not sync_tail:
        request=None
        actual_final=copy.deepcopy(expected_frame);actual_final['x'][0]=frame.x[19]+0xa0
        actual_final['x'][1]=int.from_bytes(memory.read(frame.x[19]+0x3c,4),'little')
        actual_final['x'][30]=0x98238;actual_final['pc']=0x9a97c
        assert actual_final==dict(x=[int(x,16)for x in target['frame']['x']],sp=int(target['frame']['sp'],16),pc=int(target['frame']['pc'],16),nzcv=int(target['frame']['nzcv'],16))
    elif not final_tail:
        request=memory.device_io.request(chain.missing,4,'r');assert request['PA']==0x501600a94 and request['MAIR']==0
    else:request=None
    report=dict(status='PASS_CACHED_MAILBOX_RETAINED_ENABLE_REAL_SIGNAL_POST_RETURN'if sync_tail else'PASS_CACHED_MAILBOX_RETAINED_ENABLE_TO_SIGNAL_POST_INVOKE'if final_tail else'PASS_CACHED_MAILBOX_RETAINED_ENABLE_AND_REMAINING_IRQ',stage=name,entry='0x97acc',
        receiver=hex(frame.x[19]),retained_enable_return=hex(return_pc),retained_W0=result.retained_enable.value,
        complete_retained_GPR_SP_NZCV=True,new_IRQ=None if final_tail else'0x100a6',IRQ_calls=chain.irq_calls,IRQ_real_heap_allocations=chain.irq_allocations,
        mapper_replay=0,earlier_registration_replay=0,ordered_nonstack_stores=len(expected),canonical_C_stores=len(writes),
        complete_nonstack_RAM_bytes=compared,complete_architecture_bank=True,complete_translation_domain=True,architecture_actions=len(actions),
        Device_transactions=memory.device_io.port.state()['position'],fresh_read32=0,write32='0x40'if final_tail else'0x20',
        next_missing_PC=hex(chain.stop),next_missing_VA=hex(chain.missing),next_missing_PA=None if request is None else hex(request['PA']),
        next_missing_mask=None if final_tail else'0x40',next_read_not_inferred=True,cached_original_fetch_rows=sum(fetch(r)for r in rows),
        new_guest_instructions=0,Unicorn_runs=0,parent_guest_replay=0,new_RAM_inputs=0,allocation_return_services=0,callee_write_replay=0)
    if sync_tail:
        report.update(function_return_PC=hex(chain.stop),function_W0=chain.value,sync_result=sync_calls[0]['result'],
            sync_execution_profile=1,scope_later_second_mailbox_excluded=True,later_target_stop=scope_tail['frame']['pc'],
            next_missing_PC=None,next_missing_VA=None,next_missing_PA=None)
    save(artifact('checks.json'),report);print(json.dumps(report))

if __name__=='__main__':
    p=argparse.ArgumentParser();q=Path(__file__).resolve().parents[4]
    p.add_argument('--targets',type=Path,default=q/'ane-mmu-runtime-peripherals')
    p.add_argument('--payload',type=Path,default=Path(__file__).resolve().parents[3]/'recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload')
    p.add_argument('--output',type=Path,default=q/'ane-mmu-runtime-mailbox-controller')
    p.add_argument('--cached',action='store_true')
    p.add_argument('--resume-target',help='new saved97ACC successor stage basename; does not run the earlier chain')
    p.add_argument('--sync-tail',action='store_true',help='join only stage17 and stage18 first-mailbox prefix, invoking real C signal/post')
    args=p.parse_args()
    if args.sync_tail and not args.resume_target:args.resume_target='actual-finite-device-caller-17-irq-observation-97acc'
    (check_resume if args.resume_target else check)(args)
