"""Actual97784 registration in C, compared only with saved original targets."""
from __future__ import annotations
import argparse,copy,ctypes as C,json,subprocess
from pathlib import Path
from mmu_runtime_callbacks_check import Memory,load,save,fetch
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed,snapshot,split_writes
from mmu_runtime_device_chain_check import plain
from mmu_runtime_irq_controller_check import Result as ControllerResult
from mmu_tlbi import Domain
from mmu_runtime_peripherals import FiniteASC
import mmu_runtime_io as io

class Result(C.Structure):
    _fields_=[('services',ControllerResult)]+[(n,U)for n in ('value','stop','missing','width','daif','normalized_irq','payload','context_payload','bucket','entry','lookups','inserted','updated','frees')]+[('status',C.c_uint),('returned',C.c_uint)]
class EnableFrame(C.Structure):
    _fields_=[('x',U*31),('sp',U),('pc',U),('nzcv',U)]

def restore_result(structure,values):
    for name,_ in structure._fields_:
        old=getattr(structure,name);value=values[name]
        if isinstance(old,C.Structure):restore_result(old,value)
        elif isinstance(old,C.Array):
            for i,item in enumerate(value):old[i]=item
        else:setattr(structure,name,value)

def check(args):
    args.output.mkdir(parents=True,exist_ok=True)
    source=load(args.targets/'source.json');raw=args.payload.read_bytes()
    names=['actual-finite-device-caller-7-code-97784','actual-finite-device-caller-8-code-a2a10']
    initial,target=[load(args.targets/(name+'.json.gz'))for name in names]
    return_pc=int(initial['initial_frame']['x'][30],16)
    end=next(i for i,r in enumerate(target['accesses'])if fetch(r)and r[1]==return_pc)
    rows=initial['accesses']+target['accesses'][:end]
    memory=Memory(initial,source,raw);expected_memory=Memory(initial,source,raw)
    expected=[r for r in rows if r[0]=='w'and not memory.stack(r[2])]
    supplied=[int(x,16)for x in initial['initial_frame']['x'][:4]]
    inputs=dict(hypothesis='actual97784 normalizes the IRQ, looks up the current controller hash buckets, allocates/initializes a new payload pair and32B hash entry via the real C heap, then returns its actual insertion result',
        stages=names,entry_frame=initial['initial_frame'],arguments=[hex(x)for x in supplied],defined_argument_mask=15,return_pc=hex(return_pc),
        initial_architecture=initial['initial_architecture'],initial_device_io=initial['initial_device_io'],
        scope='97784 entry through actual return9449C, excluding arch_timer successor',
        service_ABI='current Bus memory/physical/architecture callbacks and explicit DAIF; no lookup or allocator result services',
        new_guest_instructions=0,Unicorn_runs=0,parent_guest_replay=0,new_RAM_inputs=0,allocation_return_services=0,callee_write_replay=0)
    save(args.output/'experiment.json',inputs)
    compressed(args.output/'input-target.json.gz',dict(**inputs,initial_ram=initial['initial_ram'],original_scope_accesses=rows,
        original_nonstack_writes=expected,later_native_frame=target['frame'],later_native_error=target['error'],later_native_detail=target['detail']))
    cdir=Path(__file__).parent
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[str(cdir/n)for n in ('mmu_runtime_irq_registration.c','mmu_runtime_device_mapper.c')]+['-o',str(args.output/'registration.so')]
    if not args.cached:
        built=subprocess.run(command,text=True,capture_output=True);(args.output/'build.log').write_text(built.stdout+built.stderr)
        assert built.returncode==0,built.stderr
    lib=C.CDLL(str((args.output/'registration.so').resolve()));lib.runtime_irq_registration.argtypes=[C.POINTER(Bus),C.POINTER(U),U,U,C.POINTER(Result)]
    memory.arch.inputs=copy.deepcopy(initial['initial_architecture']['inputs']);memory.arch.domain=domain=Domain.restore(initial['initial_architecture']['translation_domain'])
    memory.pc=0;memory.code={};memory.accesses=[];memory.walk_count=0;memory.mmio_writes=[]
    io.restore(memory,initial['initial_device_io'],FiniteASC)
    writes=[];actions=[];strict=[];errors=[]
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
            else:raise KeyError(('unsupported registration architecture operation',kind))
            actions.append(dict(kind=kind,pc=hex(pc),operand=hex(operand),result='0x0'));out[0]=0;return 1
        except KeyError as exc:strict.append(dict(kind='action',pc=hex(pc),address=hex(operand),width=0,reason=str(exc)));return 0
        except Exception as exc:errors.append(['action',str(exc)]);return 0
    bus=Bus(None,read,physical,write,action);result=Result();arguments=(U*4)(*supplied)
    if args.cached:
        observed=load(args.output/'C-observed.json.gz');status=observed['status'];restore_result(result,observed['result'])
        writes,actions,strict,errors=(observed[k]for k in ('writes','architecture_actions','strict','errors'))
        memory.blocks=[(int(r['address'],16),bytearray.fromhex(r['data']))for r in observed['final_ram']]
        memory.arch.values=copy.deepcopy(observed['architecture_values'])
        memory.arch.domain=domain=Domain.restore(observed['translation_domain']);io.restore(memory,observed['device_io'],FiniteASC)
        memory.accesses=copy.deepcopy(observed['Device_accesses']);memory.mmio_writes=copy.deepcopy(observed['Device_writes'])
    else:
        status=lib.runtime_irq_registration(C.byref(bus),arguments,memory.arch.values['daif'],return_pc,C.byref(result))
        observed=dict(status=status,result=plain(result),writes=writes,architecture_actions=actions,strict=strict,errors=errors,
            final_ram=snapshot(memory),architecture_values=memory.arch.values,translation_domain=domain.state(),device_io=memory.device_io.state(),
            Device_accesses=memory.accesses,Device_writes=memory.mmio_writes)
        compressed(args.output/'C-observed.json.gz',observed)
    assert not errors and not strict,(errors,strict)
    assert(status,result.status,result.returned,result.value,result.stop)==(0,0,1,0,return_pc),plain(result)
    assert result.lookups==2 and result.inserted==1 and result.updated==0 and result.frees==0
    assert result.services.allocation_count==3 and list(result.services.requests)[:3]==[16,16,32]
    canonical=split_writes(expected);assert len(writes)==len(canonical),(len(writes),len(canonical))
    for i,(actual,wanted)in enumerate(zip(writes,canonical,strict=True)):
        assert actual[2:]==wanted[2:],('ordered store',i,actual,wanted)
        heap_site=0x9a17c<=wanted[1]<0x9a4bc or 0x9baa8<=wanted[1]<0x9bb30 or 0x9b964<=wanted[1]<0x9b980
        assert actual[1]==wanted[1]or actual[1]==0 and heap_site,('store PC',i,actual,wanted)
    for r in expected:expected_memory.write(r[2],bytes.fromhex(r[4]))
    compared=0
    for (base,block),(other,desired)in zip(memory.blocks,expected_memory.blocks,strict=True):
        assert base==other
        if any(a<=base and base+len(block)<=b for a,b,_ in memory.stacks):continue
        assert block==desired,('complete scope nonstack RAM',hex(base));compared+=len(block)
    assert compared==6348464,compared
    new_events=target['architecture']['events'][len(initial['initial_architecture']['events']):]
    assert all(e['pc']in ('0x9466c','0x94670')for e in new_events),new_events
    expected_actions=[dict(kind=1,pc=e['pc'],operand=e['value'],result='0x0')for e in new_events if e['mnemonic']=='msr']
    assert actions==expected_actions
    assert memory.arch.values==target['architecture']['values']
    assert domain.state()==target['architecture']['translation_domain']
    assert memory.device_io.state()==target['device_io']and not memory.mmio_writes
    assert not memory.accesses
    # Validate the actual callback/opaque context and bucket's head/tail links.
    def get(address):return int.from_bytes(memory.read(address,8),'little')
    assert get(result.payload)==supplied[2]and get(result.payload+8)==result.context_payload
    assert get(result.context_payload)==supplied[3]and get(result.context_payload+8)==0
    assert get(result.bucket)==result.entry and get(result.bucket+8)==result.entry+16
    assert[get(result.entry+8*j)for j in range(4)]==[result.normalized_irq,result.payload,0,result.bucket]
    following=[r for r in target['accesses'][end:]if fetch(r)]
    words={int(w[0],16):w for w in source['words']}
    assert following[0][1]==return_pc and following[1][1]==return_pc+4
    assert words[0xa2a00][2:]==['mov','w21, wzr']and words[0xa2a08][2:]==['mov','w0, w21']
    assert any(fetch(r)and r[1]==0xa2a00 for r in rows)and any(fetch(r)and r[1]==0xa2a08 for r in rows)
    report=dict(status='PASS_CACHED_IRQ_REGISTRATION_NATIVE_HASH_HEAP',entry='0x97784',arguments=[hex(x)for x in supplied],
        normalized_IRQ=hex(result.normalized_irq),return_PC=hex(result.stop),W0=result.value,lookups=result.lookups,inserted=result.inserted,
        allocation_requests=list(result.services.requests)[:3],allocation_results=[hex(x)for x in result.services.allocations[:3]],heap=hex(result.services.heap.heap),
        payload=hex(result.payload),context_payload=hex(result.context_payload),bucket=hex(result.bucket),entry_node=hex(result.entry),
        ordered_nonstack_stores=len(expected),canonical_C_stores=len(writes),complete_nonstack_RAM_bytes=compared,architecture_actions=len(actions),
        full_architecture_bank=True,full_translation_domain=True,Device_transactions=memory.device_io.port.state()['position'],Device_reads=0,Device_writes=0,
        later_native_PC=target['frame']['pc'],later_scope_excluded=True,cached_scope_instruction_fetches=sum(fetch(r)for r in rows),
        new_guest_instructions=0,Unicorn_runs=0,parent_guest_replay=0,new_RAM_inputs=0,allocation_return_services=0,lookup_result_services=0,callee_write_replay=0)
    save(args.output/'checks.json',report);print(json.dumps(report))

def check_timer_chain(args):
    """New whole-caller composition; no prior isolated checker is invoked."""
    import mmu_runtime_arch_timer_check as timer
    args.output.mkdir(parents=True,exist_ok=True)
    source=load(args.targets/'source.json');raw=args.payload.read_bytes()
    names=['actual-finite-device-caller-'+name for name in ('6-code-94358','7-code-97784','8-code-a2a10','9-code-976b8')]
    targets=[load(args.targets/(name+'.json.gz'))for name in names];initial,target=targets[0],targets[-1]
    rows=[r for t in targets for r in t['accesses']]
    memory=Memory(initial,source,raw);expected=[r for r in rows if r[0]=='w'and not memory.stack(r[2])]
    inputs=dict(hypothesis='actual arch_timer command1 calls the real97784 C registration and976B8 C enable, reaching the original unknown Device read without a lookup/IRQ/malloc success service',
        stages=names,initial_frame=initial['initial_frame'],initial_architecture=initial['initial_architecture'],initial_device_io=initial['initial_device_io'],
        native_strict_frame=target['frame'],native_error=target['error'],native_detail=target['detail'],
        defined_arguments='97784 maskF;976B8 mask7, X3 not read by enable',
        architecture_ABI='same initial explicit48MHz input, actual CNTP_CTL write and Domain DSB; same-Bus DAIF lock operations',
        Device_ABI='restored exhausted finite port, no new read value; no1018 write-to-readback inference',
        new_guest_instructions=0,Unicorn_runs=0,parent_guest_replay=0,new_RAM_inputs=0)
    save(args.output/'timer-chain-experiment.json',inputs)
    compressed(args.output/'timer-chain-input-target.json.gz',dict(**inputs,initial_ram=initial['initial_ram'],original_accesses=rows,
        original_nonstack_writes=expected,target_ram=target['ram_overlay'],target_architecture=target['architecture']))
    cdir=Path(__file__).parent
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[str(cdir/n)for n in
        ('mmu_runtime_arch_timer.c','mmu_runtime_irq_registration.c','mmu_runtime_device_mapper.c')]+['-o',str(args.output/'timer-chain.so')]
    built=subprocess.run(command,text=True,capture_output=True);(args.output/'timer-chain-build.log').write_text(built.stdout+built.stderr)
    assert built.returncode==0,built.stderr
    lib=C.CDLL(str((args.output/'timer-chain.so').resolve()))
    lib.runtime_irq_registration.argtypes=[C.POINTER(Bus),C.POINTER(U),U,U,C.POINTER(Result)]
    lib.runtime_irq_enable.argtypes=[C.POINTER(Bus),C.POINTER(U),U,U,C.POINTER(Result)]
    lib.runtime_arch_timer_reference.argtypes=[C.POINTER(U),timer.finite.READ,timer.finite.WRITE,timer.finite.ARCH,timer.ACTION,timer.INVOKE,C.c_void_p,C.POINTER(timer.Result)]
    memory.arch.inputs=copy.deepcopy(initial['initial_architecture']['inputs']);memory.arch.domain=domain=Domain.restore(initial['initial_architecture']['translation_domain'])
    memory.pc=0;memory.code={};memory.accesses=[];memory.walk_count=0;memory.mmio_writes=[]
    io.restore(memory,initial['initial_device_io'],FiniteASC)
    writes=[];events=[];strict=[];errors=[];callees=[]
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
    def irq_action(_,kind,pc,operand,out):
        try:
            if kind!=1 or pc!=0x94670:raise KeyError(('unknown IRQ architecture operation',kind,pc))
            memory.arch.values['daif']|=operand<<6;events.append(dict(pc=hex(pc),kind='msr',value=hex(operand)));out[0]=0;return 1
        except Exception as exc:errors.append(['IRQ action',str(exc)]);return 0
    @timer.finite.ARCH
    def architecture(_,pc,reg,out):
        if(pc,reg)!=(0x94394,1):errors.append(['frequency site',pc,reg]);return 0
        if 'cntfrq_el0'in memory.arch.values:value=memory.arch.values['cntfrq_el0']
        elif 'cntfrq_el0'in memory.arch.inputs:value=memory.arch.inputs['cntfrq_el0']
        else:strict.append(dict(kind='architecture',pc=hex(pc),register='cntfrq_el0'));return 0
        out[0]=value;events.append(dict(pc=hex(pc),kind='mrs',value=hex(value)));return 1
    @timer.ACTION
    def timer_action(_,pc,kind,value):
        try:
            if(pc,kind)==(0x943ac,1):memory.arch.values['cntp_ctl_el0']=value;mnemonic='msr'
            elif(pc,kind)==(0x943b0,2):domain.dsb('sy');mnemonic='dsb'
            else:raise KeyError(('unknown timer architecture operation',pc,kind))
            events.append(dict(pc=hex(pc),kind=mnemonic,value=hex(value)));return 1
        except Exception as exc:errors.append(['timer action',str(exc)]);return 0
    mapper=Bus(None,read,physical,write,irq_action)
    @timer.INVOKE
    def invoke(_,call_pointer,out_pointer):
        call=call_pointer.contents;out=out_pointer.contents;detail=Result()
        try:
            if call.target==0x97784 and call.defined_argument_mask==15:
                actual=(U*4)(*call.arguments);lib.runtime_irq_registration(C.byref(mapper),actual,memory.arch.values['daif'],call.return_pc,C.byref(detail))
            elif call.target==0x976b8 and call.defined_argument_mask==7:
                actual=(U*3)(*call.arguments[:3]);lib.runtime_irq_enable(C.byref(mapper),actual,memory.arch.values['daif'],call.return_pc,C.byref(detail))
            else:raise KeyError(('unknown real IRQ invoke',hex(call.target),call.defined_argument_mask))
            for field in ('value','stop','missing','width','status','returned'):setattr(out,field,getattr(detail,field))
            callees.append(dict(call=timer.plain(call),result=plain(detail)))
            return int(detail.status==0 and detail.returned==1)
        except Exception as exc:errors.append(['invoke',str(exc)]);return 0
    result=timer.Result();registers=(U*31)(*(int(x,16)for x in initial['initial_frame']['x']))
    status=lib.runtime_arch_timer_reference(registers,read,write,architecture,timer_action,invoke,None,C.byref(result))
    observed=dict(status=status,result=timer.plain(result),callees=callees,writes=writes,architecture_events=events,strict=strict,errors=errors,
        final_ram=snapshot(memory),architecture_values=memory.arch.values,translation_domain=domain.state(),device_io=memory.device_io.state(),
        Device_accesses=memory.accesses,Device_writes=memory.mmio_writes)
    compressed(args.output/'timer-chain-C-observed.json.gz',observed)
    assert not errors,errors
    assert(status,result.status,result.returned,result.calls,result.stop,result.missing,result.width)==(5,5,0,2,0x97acc,0x2e0001018,4),timer.plain(result)
    assert result.callee.status==1 and result.callee.returned==0
    assert len(callees)==2 and callees[0]['result']['returned']==1 and callees[0]['result']['value']==0
    assert callees[0]['result']['inserted']==1 and callees[0]['result']['services']['allocation_count']==3
    assert callees[1]['result']['services']['allocation_count']==0
    canonical=split_writes(expected);assert len(writes)==len(canonical),(len(writes),len(canonical))
    for i,(actual,wanted)in enumerate(zip(writes,canonical,strict=True)):
        assert actual[2:]==wanted[2:],('ordered store',i,actual,wanted)
        heap_site=0x9a17c<=wanted[1]<0x9a4bc or 0x9baa8<=wanted[1]<0x9bb30 or 0x9b964<=wanted[1]<0x9b980
        assert actual[1]==wanted[1]or actual[1]==0 and heap_site,('store PC',i,actual,wanted)
    finals={int(r['address'],16):bytes.fromhex(r['data'])for r in target['ram_overlay']};compared=0
    for base,block in memory.blocks:
        if any(a<=base and base+len(block)<=b for a,b,_ in memory.stacks):continue
        assert bytes(block)==finals[base],('complete final nonstack RAM',hex(base));compared+=len(block)
    assert compared==6348464,compared
    assert memory.arch.values==target['architecture']['values']
    assert domain.state()==target['architecture']['translation_domain']
    assert memory.device_io.state()==target['device_io']and not memory.mmio_writes
    expected_events=[dict(pc=e['pc'],kind=e['mnemonic'],value=e['value'])for e in target['architecture']['events'][len(initial['initial_architecture']['events']):]if e['pc']!='0x9466c']
    assert events==expected_events,(events,expected_events)
    assert len(strict)==1 and strict[0]['pc']=='0x97acc'and'finite ASC transaction input exhausted'in strict[0]['reason']
    request=memory.device_io.request(result.missing,4,'r');assert(request['PA'],request['MAIR'])==(0x501601018,0)
    assert target['frame']['pc']=='0x97acc'and target['error']==1 and int(target['detail'],16)==result.missing
    report=dict(status='PASS_CACHED_ARCH_TIMER_REAL_IRQ_CHAIN',entry='0x94358',receiver=hex(registers[0]),
        real_callees=['0x97784','0x976b8'],defined_masks=[15,7],registration_return='0x9449c/W0=0',IRQ_entry_inserted=1,
        allocations=callees[0]['result']['services']['allocation_count'],ordered_nonstack_stores=len(expected),canonical_C_stores=len(writes),
        complete_nonstack_RAM_bytes=compared,full_architecture_bank=True,full_translation_domain=True,architecture_events=events,
        stop='0x97acc',missing_VA=hex(result.missing),missing_PA=hex(request['PA']),width=4,MAIR=0,Device_transactions=memory.device_io.port.state()['position'],
        Device_reads_supplied=0,Device_writes=0,cached_original_fetches=sum(fetch(r)for r in rows),
        new_guest_instructions=0,Unicorn_runs=0,parent_guest_replay=0,new_RAM_inputs=0,allocation_return_services=0,lookup_result_services=0,callee_write_replay=0)
    save(args.output/'timer-chain-checks.json',report)
    save(args.output/'combined-checks.json',dict(status='PASS_IRQ_REGISTRATION_AND_ARCH_TIMER_CHAIN',registration=load(args.output/'checks.json'),timer_chain=report))
    print(json.dumps(report))

def check_enable_resume(args):
    """Only97ACC's new read/write successor, preserving its actual GPR bank."""
    args.output.mkdir(parents=True,exist_ok=True)
    source=load(args.targets/'source.json');raw=args.payload.read_bytes()
    name='actual-finite-device-caller-10-irq-enable-97acc'
    target=load(args.targets/(name+'.json.gz'));f=target['initial_frame']
    memory=Memory(target,source,raw);return_pc=int(f['x'][30],16)
    end=next(i for i,r in enumerate(target['accesses'])if fetch(r)and r[1]==return_pc)
    rows=target['accesses'][:end]
    native_io=[r for r in rows if r[0]in ('r','w')and not fetch(r)and not memory.stack(r[2])]
    expected=[r for r in native_io if r[0]=='w']
    observation=source['peripheral_irq_enable_observation']
    read32=observation['transactions'][0]['read32']
    inputs=dict(hypothesis='resume the actual97ACC bank, read the independently admitted Device observation, retire TST/CSET and the97AE8 write, and return the real X30 without registration/allocation replay',
        stage=name,initial_frame=f,initial_architecture=target['initial_architecture'],initial_device_io=target['initial_device_io'],
        independent_observation=observation,scope_end_before=hex(return_pc),
        finite_function_ABIs=[dict(fresh_read32=x,native=False,source='independent finite read occurrence; never prior writeback')for x in (0,2)],
        register_transport='all31 GPRs/SP/PC/packed low4 NZCV; caller retains SIMD/system banks/diagnostics',
        new_guest_instructions=0,Unicorn_runs=0,registration_replay=0,allocation_replay=0,parent_guest_replay=0,new_RAM_inputs=0)
    save(args.output/'resume-enable-experiment.json',inputs)
    compressed(args.output/'resume-enable-input-target.json.gz',dict(**inputs,initial_ram=target['initial_ram'],original_scope_accesses=rows,
        original_ordered_IO=native_io,later_native_frame=target['frame'],later_native_error=target['error'],later_native_detail=target['detail']))
    cdir=Path(__file__).parent;path=args.output/'resume-enable.so'
    if not args.cached:
        command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[str(cdir/n)for n in ('mmu_runtime_irq_registration.c','mmu_runtime_device_mapper.c')]+['-o',str(path)]
        built=subprocess.run(command,text=True,capture_output=True);(args.output/'resume-enable-build.log').write_text(built.stdout+built.stderr)
        assert built.returncode==0,built.stderr
    lib=C.CDLL(str(path.resolve()));lib.runtime_irq_enable_resume97acc.argtypes=[C.POINTER(Bus),C.POINTER(EnableFrame),C.POINTER(Result)]
    memory.arch.inputs=copy.deepcopy(target['initial_architecture']['inputs']);memory.arch.domain=domain=Domain.restore(target['initial_architecture']['translation_domain'])
    memory.pc=0;memory.code={};memory.accesses=[];memory.walk_count=0;memory.mmio_writes=[]
    io.restore(memory,target['initial_device_io'],FiniteASC)
    writes=[];strict=[];errors=[]
    @Read
    def read(_,pc,address,width,out):
        memory.pc=pc
        try:out[0]=int.from_bytes(memory.read(address,width),'little');return 1
        except KeyError as exc:strict.append(['read',hex(pc),hex(address),width,str(exc)]);return 0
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
        except KeyError as exc:strict.append(['write',hex(pc),hex(address),width,str(exc)]);return 0
        except Exception as exc:errors.append(['write',str(exc)]);return 0
    @Action
    def action(_,kind,pc,operand,out):strict.append(['unexpected action',kind,hex(pc)]);return 0
    def initial_frame():
        return EnableFrame((U*31)(*(int(v,16)for v in f['x'])),int(f['sp'],16),int(f['pc'],16),int(f['nzcv'],16))
    def expected_frame(value):
        expected=plain(initial_frame());mask=expected['x'][9]&0xffffffff
        test=value&mask;previous=int(test==0)
        expected['x'][8]=expected['x'][0]=previous;expected['pc']=expected['x'][30]
        expected['nzcv']=(8 if test&0x80000000 else 0)|(4 if test==0 else 0)
        assert expected['x'][4]==0,'different retained W4 needs its additional native branch oracle'
        return expected
    bus=Bus(None,read,physical,write,action);result=Result();frame=initial_frame()
    if args.cached:
        observed=load(args.output/'resume-enable-C-observed.json.gz');status=observed['status']
        restore_result(result,observed['result']);restore_result(frame,observed['frame'])
        writes,strict,errors=(observed[k]for k in ('writes','strict','errors'))
        memory.blocks=[(int(r['address'],16),bytearray.fromhex(r['data']))for r in observed['final_ram']]
        memory.arch.values=copy.deepcopy(observed['architecture_values']);memory.arch.domain=domain=Domain.restore(observed['translation_domain'])
        io.restore(memory,observed['device_io'],FiniteASC);memory.accesses=observed['Device_accesses'];memory.mmio_writes=observed['Device_writes']
    else:
        status=lib.runtime_irq_enable_resume97acc(C.byref(bus),C.byref(frame),C.byref(result))
        observed=dict(status=status,result=plain(result),frame=plain(frame),writes=writes,strict=strict,errors=errors,final_ram=snapshot(memory),
            architecture_values=memory.arch.values,translation_domain=domain.state(),device_io=memory.device_io.state(),
            Device_accesses=memory.accesses,Device_writes=memory.mmio_writes)
        compressed(args.output/'resume-enable-C-observed.json.gz',observed)
    assert not errors and not strict,(errors,strict)
    assert(status,result.status,result.returned,result.value,result.stop)==(0,0,1,0,return_pc),plain(result)
    assert result.services.allocation_count==0 and result.lookups==0
    assert plain(frame)==expected_frame(read32),('all31 GPR/SP/PC/NZCV',plain(frame),expected_frame(read32))
    assert[list(r)for r in memory.accesses]==native_io and writes==expected,('complete ordered IO',memory.accesses,native_io)
    assert memory.device_io.state()==target['device_io']and memory.device_io.port.state()['position']==49
    prior_writes=target['initial_architecture']['mmio_writes']
    assert memory.mmio_writes==target['mmio_writes'][len(prior_writes):]and len(memory.mmio_writes)==1
    assert not[r for r in target['accesses'][end:]if r[0]=='w'and not memory.stack(r[2])]
    assert not target['architecture']['events'][len(target['initial_architecture']['events']):]
    finals={int(r['address'],16):bytes.fromhex(r['data'])for r in target['ram_overlay']};compared=0
    for base,block in memory.blocks:
        if any(a<=base and base+len(block)<=b for a,b,_ in memory.stacks):continue
        assert bytes(block)==finals[base],('complete final nonstack RAM',hex(base));compared+=len(block)
    assert compared==6348464
    assert memory.arch.values==target['architecture']['values']and domain.state()==target['architecture']['translation_domain']
    assert observation['readback_inferred_from_previous_writes']is False and read32==2
    assert[hex(r[1])for r in rows if fetch(r)]==['0x97acc','0x97ad0','0x97ad4','0x97ad8','0x97ae8','0x97aec','0x97afc','0x97b00']
    # Additional changed inputs exercise both actual return branches without
    # guest execution or a persistent register/readback model.
    if args.cached and(args.output/'resume-enable-ABI-C-observed.json').exists():abi_rows=load(args.output/'resume-enable-ABI-C-observed.json')
    else:
        abi_rows=[]
        for fresh in (0,2):
            finite_io=[]
            @Read
            def finite_read(_,pc,address,width,out):
                if(pc,address,width)!=(0x97acc,int(f['x'][10],16)+int(f['x'][11],16),4)or finite_io:return 0
                out[0]=fresh;finite_io.append(['r',pc,address,width,fresh]);return 1
            @Write
            def finite_write(_,pc,address,width,value):
                if(pc,address,width)!=(0x97ae8,int(f['x'][10],16)+int(f['x'][11],16),4)or len(finite_io)!=1:return 0
                finite_io.append(['w',pc,address,width,int(value)]);return 1
            finite_bus=Bus(None,finite_read,Read(),finite_write,Action());finite_frame=initial_frame();finite_result=Result()
            finite_status=lib.runtime_irq_enable_resume97acc(C.byref(finite_bus),C.byref(finite_frame),C.byref(finite_result))
            abi_rows.append(dict(fresh_read32=fresh,status=finite_status,result=plain(finite_result),frame=plain(finite_frame),ordered_IO=finite_io))
        save(args.output/'resume-enable-ABI-C-observed.json',abi_rows)
    for case in abi_rows:
        fresh=case['fresh_read32'];assert case['status']==0 and case['result']['returned']==1
        assert case['frame']==expected_frame(fresh)
        assert case['result']['value']==int(not(fresh&2))
        assert[(r[0],r[4])for r in case['ordered_IO']]==[('r',fresh),('w',2)]
    report=dict(status='PASS_CACHED_IRQ_ENABLE_RETAINED_FRAME_RESUME',entry='0x97acc',return_PC=hex(result.stop),fresh_Device_read32=read32,W0=result.value,
        all31_GPR_SP_PC_NZCV=True,SIMD_and_architecture_banks='retained by caller; no instruction in this scope modifies SIMD/system banks',
        ordered_Device_reads=1,ordered_Device_writes=1,Device_transactions=49,complete_nonstack_RAM_bytes=compared,full_architecture_bank=True,full_translation_domain=True,
        finite_ABI_returns=[dict(read32=r['fresh_read32'],W0=r['result']['value'])for r in abi_rows],native_scope_instructions=8,
        subsequent_native_PC=target['frame']['pc'],subsequent_scope_excluded=True,new_guest_instructions=0,Unicorn_runs=0,
        registration_replay=0,allocation_replay=0,parent_guest_replay=0,new_RAM_inputs=0)
    save(args.output/'resume-enable-checks.json',report);print(json.dumps(report))

if __name__=='__main__':
    p=argparse.ArgumentParser();q=Path(__file__).resolve().parents[4]
    p.add_argument('--targets',type=Path,default=q/'ane-mmu-runtime-peripherals')
    p.add_argument('--payload',type=Path,default=Path(__file__).resolve().parents[3]/'recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload')
    p.add_argument('--output',type=Path,default=q/'ane-mmu-runtime-irq-registration')
    p.add_argument('--cached',action='store_true',help='compare already saved C output without executing it again')
    p.add_argument('--timer-chain',action='store_true',help='new complete timer ->registration ->enable composition')
    p.add_argument('--resume-enable',action='store_true',help='only the new retained97ACC Frame successor')
    args=p.parse_args();(check_enable_resume if args.resume_enable else check_timer_chain if args.timer_chain else check)(args)
