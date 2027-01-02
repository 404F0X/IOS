"""Compare saved first-thread stages with original words and independent C."""
from __future__ import annotations
import argparse,ctypes as C,inspect,json,subprocess
from pathlib import Path
import mmu_runtime_thread as m
from mmu_runtime_configuration_check import original as parent_original
from mmu_runtime_callbacks_check import image as image_layout

U=C.c_uint64
FIELDS='thread context request_thread request_context current tpidrro stop missing missing_size'.split()
class Reference(C.Structure):_fields_=[(name,U)for name in FIELDS]
class FactoryReference(C.Structure):
    _fields_=[('state',Reference),('value',U),('daif',U),('status',C.c_uint),('returned',C.c_uint)]
class ReserveReference(C.Structure):
    _fields_=[(n,U)for n in 'value stop missing width daif old_table new_table old_capacity new_capacity'.split()]+[
        ('status',C.c_uint),('returned',C.c_uint)]
class AccountingReference(C.Structure):
    _fields_=[(n,U)for n in 'value stop missing width daif thread accounting timestamp counter_reads'.split()]+[
        ('status',C.c_uint),('returned',C.c_uint)]


def accounting_resume_check(args):
    """Only the saved new counter continuation; never replay the constructor."""
    from mmu_runtime_callbacks_check import Memory,load,save
    from mmu_runtime_device_mapper_check import Action,compressed,snapshot,split_writes
    from mmu_runtime_device_chain_check import plain
    from mmu_runtime_irq_registration_check import restore_result
    args.output.mkdir(parents=True,exist_ok=True)
    source=load(args.targets/'source.json');irq=args.irq_accounting_resume;request=args.request_resume
    name=('actual-runtime-thread-counters-4-94644'if request else
        'actual-runtime-thread-counter-3-94644'if irq else 'actual-runtime-thread-counter-2-94644')
    target=load(args.targets/(name+'.json.gz'));f=target['initial_frame'];bank=target['initial_architecture']
    initial_lr,final_lr=('0x946a8',None)if request else('0x94700','0x946a8')if irq else('0xa4cf0','0x94700')
    assert(f['pc'],f['x'][30])==('0x94644',initial_lr)
    if request:assert(target['frame']['pc'],target['error'])==('0x9b764',0)
    else:assert(target['frame']['pc'],target['frame']['x'][30],target['error'])==('0x94644',final_lr,3)
    raw=args.payload.read_bytes();memory=Memory(target,source,raw)
    arch=m.Architecture(source['words']);arch.restore(bank);memory.arch=arch;arch.bus=memory
    counter=bank['inputs']['counter_observations'];position=counter['position']
    assert len(counter['observations'])>=position+1
    expected=[r for r in target['accesses']if r[0]=='w'and not memory.stack(r[2])]
    hypothesis=('resume the actual IRQ-disable accounting-start timer with one observation, execute the existing start/phase algorithms, restore the live94660 caller stack and run the shared real scheduler request to the first SVC without consuming later observations'
        if request else'resume active IRQ-accounting end with its one new timer observation, accumulate elapsed ticks and restore IRQs, return through the actual factory stack to9B5E0, then execute the real9B6C0 disable-IRQ accounting-start path to its independent missing counter'
        if irq else'resume the first-current event1 timer query, consume exactly its new observation with the existing timer C algorithm, publish accounting and release the actual scheduler lock, then stop at the independent active IRQ-accounting timer read')
    experiment=dict(hypothesis=hypothesis,
        stage=name,scope=dict(entry='0x94644 LR='+initial_lr,stop='0x9b764 before SVC'if request else'0x94644 LR='+final_lr),
        initial_frame=f,counter_input=counter,RAM_input='only this stage.initial_ram and existing own file backing',
        stack_input=('same saved94660 frame, actual9B6E0 caller return atSP+18; request incoming DAIF from original9B6D8 preserved inX23'if request else'same saved946C8 frame, factory thread atSP+8 and real caller return atSP+18'if irq else'same saved A4BA8 frame, restore flags at SP+c/+10 and factory callee-saved registers at SP+40/+50/+68'),
        guest_instructions=0,Unicorn_runs=0,parent_guest_replay=0,constructor_replay=0,allocation_return_services=0,callee_write_replay=0)
    save(args.output/'experiment.json',experiment)
    compressed(args.output/'input-target.json.gz',dict(**experiment,initial_architecture=bank,
        initial_ram=target['initial_ram'],file_data_ranges=target['file_data_ranges'],original_nonstack_writes=expected,
        original_final_frame=target['frame']))
    library=args.output/'accounting-reference.so'
    if not args.cached_reference:
        command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(Path(m.__file__).with_suffix('.c')),'-o',str(library)]
        built=subprocess.run(command,text=True,capture_output=True);(args.output/'build.log').write_text(built.stdout+built.stderr)
        assert not built.returncode,built.stderr
    lib=C.CDLL(str(library.resolve()));Read=C.CFUNCTYPE(U,U,C.c_uint)
    Write=C.CFUNCTYPE(None,U,U,U,C.c_uint);Backed=C.CFUNCTYPE(C.c_int,U,C.c_uint)
    reference=(lib.runtime_thread_request_resume94644 if request else lib.runtime_thread_irq_accounting_resume94644 if irq else lib.runtime_thread_accounting_resume94644)
    reference.argtypes=[C.POINTER(U),U,U,Read,Write,Backed,Action,C.c_void_p,C.POINTER(AccountingReference)]
    failures=[];writes=[];actions=[];strict=[]
    @Read
    def read(address,width):
        try:return int.from_bytes(memory.read(address,width),'little')
        except Exception as exc:failures.append(['read',hex(address),repr(exc)]);return 0
    @Write
    def write(address,low,high,width):
        try:
            data=(low|(high<<64)).to_bytes(16,'little')[:width];memory.write(address,data)
            if not memory.stack(address):
                for i in range(0,width,8):part=data[i:i+8];writes.append([address+i,len(part),part.hex()])
        except Exception as exc:failures.append(['write',hex(address),repr(exc)])
    @Backed
    def backed(address,width):
        try:memory.read(address,width);return 1
        except KeyError:return 0
        except Exception as exc:failures.append(['backed',hex(address),repr(exc)]);return 0
    @Action
    def action(_,kind,pc,operand,out):
        before=json.dumps(arch.state(),sort_keys=True)
        try:
            word=arch.sites[pc][0]
            if kind==8:assert operand==word
            elif kind not in(1,2):raise KeyError(('unsupported accounting architecture operation',kind,hex(pc)))
            value=arch.operation(pc,word,0,0)
            actions.append(dict(kind=kind,pc=hex(pc),operand=hex(operand),result=hex(value)));out[0]=value;return 1
        except KeyError as exc:
            if(kind,pc,operand)==(8,0x94644,0xd53be028):
                assert json.dumps(arch.state(),sort_keys=True)==before,'missing counter changed architecture'
                strict.append(dict(kind=kind,pc=hex(pc),operand=hex(operand),reason=str(exc)));return 0
            failures.append(['architecture',hex(pc),repr(exc)]);return 0
        except Exception as exc:failures.append(['architecture',hex(pc),repr(exc)]);return 0
    result=AccountingReference()
    if args.cached_reference:
        observed=load(args.output/'C-target.json.gz');status=observed['status'];restore_result(result,observed['result'])
        failures,writes,actions,strict=observed['failures'],observed['writes'],observed['actions'],observed['strict'];arch.restore(observed['architecture'])
        memory.blocks=[(int(r['address'],16),bytearray.fromhex(r['data']))for r in observed['final_ram']]
    else:
        registers=(U*31)(*(int(v,16)for v in f['x']))
        status=reference(registers,int(f['sp'],16),bank['values']['daif'],
            read,write,backed,action,None,C.byref(result))
        compressed(args.output/'C-target.json.gz',dict(status=status,result=plain(result),failures=failures,writes=writes,
            actions=actions,strict=strict,architecture=arch.state(),final_ram=snapshot(memory)))
    assert not failures,failures
    wanted=(0,0,0,0x9b764,0)if request else(103,103,0,0x94644,0)
    assert(status,result.status,result.returned,result.stop,result.missing)==wanted,plain(result)
    canonical=[r[2:]for r in split_writes(expected)]
    assert writes==canonical,('ordered nonstack writes',len(writes),len(canonical),
        next(((i,a,b)for i,(a,b)in enumerate(zip(writes,canonical))if a!=b),None))
    oracle=Memory(target,source,raw)
    for row in expected:oracle.write(row[2],bytes.fromhex(row[4]))
    compared=0
    for(a,data),(b,wanted)in zip(memory.blocks,oracle.blocks,strict=True):
        assert a==b
        if memory.stack(a):continue
        assert data==wanted,('complete nonstack RAM',hex(a));compared+=len(data)
    assert arch.state()==target['architecture'],'complete architecture bank/events/inputs/domain'
    assert result.counter_reads==1 and len(strict)==(0 if request else 1)and len(actions)==(5 if irq or request else 3)
    assert arch.inputs['counter_observations']['position']==position+1
    report=dict(status=('PASS_SAME_RESET_REQUEST_TO_FIRST_SVC_C'if request else'PASS_SAME_RESET_IRQ_ACCOUNTING_END_TO_START_C'if irq else'PASS_SAME_RESET_FIRST_CURRENT_ACCOUNTING_CONTINUATION_C'),stage=name,scope=experiment['scope'],
        C=plain(result),ordered_nonstack_writes=len(writes),complete_nonstack_RAM_bytes=compared,
        successful_architecture_actions=len(actions),strict_counter_reads=len(strict),complete_architecture_equal=True,
        first_query=('request9B6DC/94660 disable IRQ active accounting start,946A4->94644, LR=946A8'if request else'factory9B5DC scheduler lock release ->946C4 active IRQ accounting end,946FC->94644, LR=94700'if irq else'A4BA8 event1 first-current accounting, A4CEC->94644, LR=A4CF0'),
        next_query=('none; pending first SVC at9B764'if request else'factory9B5EC ->9B6C0 request ->9B6DC/94660 disable IRQ active accounting start,946A4->94644, LR=946A8'if irq else'factory9B5DC scheduler lock release ->946C4 active IRQ accounting end,946FC->94644, LR=94700'),
        counter_position=[position,position+1],guest_instructions=0,Unicorn_runs=0,parent_guest_replay=0,
        unconsumed_counter_observations=len(counter['observations'])-position-1,
        constructor_replay=0,allocation_return_services=0,callee_write_replay=0,target_saved_before_compare=True)
    save(args.output/'checks.json',report);print(json.dumps(report,indent=2))


def adopt_prefix_check(args):
    """Saved current-stack input only; no original runner or Unicorn calls."""
    from mmu_runtime_callbacks_check import Memory,load,save,fetch
    from mmu_runtime_device_mapper_check import Action,compressed,snapshot,split_writes
    from mmu_runtime_device_chain_check import plain
    from mmu_runtime_irq_registration_check import restore_result
    args.output.mkdir(parents=True,exist_ok=True)
    source=load(args.targets/'source.json')
    # Freeze this checked prefix even when the main runner appends new stages.
    names=['actual-runtime-thread','actual-runtime-thread-constant-d4120']
    assert source['runtime_thread_stages'][:len(names)]==names
    targets=[load(args.targets/(n+'.json.gz'))for n in names];first,last=targets[0],targets[-1]
    assert int(first['initial_frame']['pc'],16)==0x7c14
    assert(last['frame']['pc'],last['error'],last['detail'])==('0x94644',3,'0xd53be028')
    assert load(args.targets/'original-checks.json')['status']=='PASS_SAVED_FIRST_THREAD_ORIGINAL_STAGES'
    admission=next(v for v in source['peripheral_cold_constants']if int(v['VA'],16)==0xd4120)
    assert admission['size']==8 and admission['prior_same_Bus_RAM_bytes']==0
    raw=args.payload.read_bytes();memory=Memory(first,source,raw)
    # Admit the proven file slot, not any later RAM. All ordinary RAM remains
    # the actual7C14 initial RAM and receives only independent C stores.
    memory.ranges=last['file_data_ranges']
    assert memory.read(0xd4120,8).hex()==admission['data']
    bank=first['initial_architecture'];arch=m.Architecture(source['words']);arch.restore(bank)
    memory.arch=arch;arch.bus=memory
    def actual(name):
        value=arch.values.get(name,arch.inputs.get(name));assert type(value)is int,('same-Bus bank missing',name);return value
    arguments=[0xb46c0,1,0,0,0,1]
    producers=[row for row in source['words']if 0x7c14<=int(row[0],16)<=0x7c30]
    expected=[r for t in targets for r in t['accesses']if r[0]=='w'and not memory.stack(r[2])]
    experiment=dict(hypothesis='actual7C14 System Thread arguments run the shared9B200 factory against its own reset heap, adopt the current stack, publish registry/current and execute first-current accounting to its new strict CNTPCT read',
        stages=names,scope=dict(entry='0x7c14 argument producer +9b200 C factory',stop='0x94644'),
        arguments=arguments,argument_producer_words=producers,initial_frame=first['initial_frame'],initial_architecture=bank,
        explicit_file_input=admission,RAM_input='only actual7C14.initial_ram; no later RAM input',
        CPU_input='same-Bus CurrentEL4/SPSel0/DAIF200; actual algorithm architecture callbacks',
        missing_counter='new94644 read has no observation; consumed earlier counter value is not reused',
        guest_instructions=0,Unicorn_runs=0,parent_guest_replay=0,allocation_return_services=0,callee_write_replay=0)
    save(args.output/'experiment.json',experiment)
    compressed(args.output/'input-target.json.gz',dict(**experiment,initial_ram=first['initial_ram'],
        file_data_ranges=memory.ranges,original_nonstack_writes=expected,original_final_frame=last['frame']))
    library=args.output/'adopt-reference.so'
    if not args.cached_reference:
        command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(Path(m.__file__).with_suffix('.c')),'-o',str(library)]
        built=subprocess.run(command,text=True,capture_output=True);(args.output/'build.log').write_text(built.stdout+built.stderr)
        assert not built.returncode,built.stderr
    lib=C.CDLL(str(library.resolve()));Read=C.CFUNCTYPE(U,U,C.c_uint)
    Write=C.CFUNCTYPE(None,U,U,U,C.c_uint);Backed=C.CFUNCTYPE(C.c_int,U,C.c_uint)
    lib.runtime_thread_factory_with_architecture.argtypes=[C.POINTER(U),U,U,U,U,Read,Write,Backed,Action,C.c_void_p,C.POINTER(FactoryReference)]
    failures=[];writes=[];actions=[]
    @Read
    def read(address,width):
        try:return int.from_bytes(memory.read(address,width),'little')
        except Exception as exc:failures.append(['read',hex(address),repr(exc)]);return 0
    @Write
    def write(address,low,high,width):
        try:
            data=(low|(high<<64)).to_bytes(16,'little')[:width];memory.write(address,data)
            if not memory.stack(address):
                for i in range(0,width,8):part=data[i:i+8];writes.append([address+i,len(part),part.hex()])
        except Exception as exc:failures.append(['write',hex(address),repr(exc)])
    @Backed
    def backed(address,width):
        try:memory.read(address,width);return 1
        except KeyError:return 0
        except Exception as exc:failures.append(['backed',hex(address),repr(exc)]);return 0
    @Action
    def action(_,kind,pc,operand,out):
        try:
            word=arch.sites[pc][0]
            if kind==8:assert operand==word
            elif kind not in(1,2,9):raise KeyError(('unsupported adopt architecture operation',kind,hex(pc)))
            value=arch.operation(pc,word,operand if kind==9 else 0,0)
            actions.append(dict(kind=kind,pc=hex(pc),operand=hex(operand),result=hex(value)));out[0]=value;return 1
        except Exception as exc:failures.append(['architecture',hex(pc),repr(exc)]);return 0
    result=FactoryReference()
    if args.cached_reference:
        observed=load(args.output/'C-target.json.gz');status=observed['status'];restore_result(result,observed['result'])
        failures,writes,actions=observed['failures'],observed['writes'],observed['actions'];arch.restore(observed['architecture'])
        memory.blocks=[(int(r['address'],16),bytearray.fromhex(r['data']))for r in observed['final_ram']]
    else:
        status=lib.runtime_thread_factory_with_architecture((U*6)(*arguments),0x7c34,actual('currentel'),actual('spsel'),actual('daif'),
            read,write,backed,action,None,C.byref(result))
        compressed(args.output/'C-target.json.gz',dict(status=status,result=plain(result),failures=failures,writes=writes,
            actions=actions,architecture=arch.state(),final_ram=snapshot(memory)))
    assert not failures,failures
    assert(status,result.status,result.returned,result.state.stop,result.state.missing)==(103,103,0,0x94644,0),plain(result)
    canonical=[r[2:]for r in split_writes(expected)]
    assert writes==canonical,('complete ordered nonstack writes',len(writes),len(canonical),
        next(((i,a,b)for i,(a,b)in enumerate(zip(writes,canonical))if a!=b),None))
    oracle=Memory(first,source,raw);oracle.ranges=memory.ranges
    for row in expected:oracle.write(row[2],bytes.fromhex(row[4]))
    compared=0
    for (a,data),(b,wanted)in zip(memory.blocks,oracle.blocks,strict=True):
        assert a==b
        if memory.stack(a):continue
        assert data==wanted,('complete nonstack RAM',hex(a));compared+=len(data)
    assert arch.state()==last['architecture'],'complete architecture bank/events/inputs/domain'
    assert result.daif==0x2c0 and result.state.current==int.from_bytes(memory.read(0xd9e28,8),'little')
    assert result.state.tpidrro==arch.values['tpidrro_el0']==result.state.context
    report=dict(status='PASS_SAME_RESET_CURRENT_STACK_ADOPT_PREFIX_C',scope=experiment['scope'],stages=names,C=plain(result),
        ordered_nonstack_writes=len(writes),complete_nonstack_RAM_bytes=compared,architecture_actions=len(actions),
        complete_architecture_equal=True,explicit_file_slot='0xd4120',counter_observation_consumed=False,
        pending=dict(pc=last['frame']['pc'],error=last['error'],detail=last['detail']),
        guest_instructions=0,Unicorn_runs=0,parent_guest_replay=0,allocation_return_services=0,callee_write_replay=0,
        target_saved_before_compare=True)
    save(args.output/'checks.json',report);print(json.dumps(report,indent=2))


def reserve_check(args):
    """New9C350 input only: cached42+43, exact first caller return scope."""
    from mmu_runtime_callbacks_check import Memory,load,save,fetch
    from mmu_runtime_device_mapper_check import Action,compressed,snapshot,split_writes
    from mmu_runtime_device_chain_check import plain
    from mmu_runtime_irq_registration_check import restore_result
    args.output.mkdir(parents=True,exist_ok=True)
    source=load(args.targets/'source.json');targets=[load(args.targets/(name+'.json.gz'))for name in args.reserve_stages]
    first,last=targets[0],targets[-1];f=first['initial_frame'];assert int(f['pc'],16)==0x9c350
    ret=int(f['x'][30],16);count=int(f['x'][0],16);rows=[r for t in targets for r in t['accesses']]
    end=next(i for i,r in enumerate(rows)if fetch(r)and r[1]==ret);rows=rows[:end]
    scoped_events=[];base=0
    for target in targets:
        local=target['accesses'];cursor=0
        for e in target['architecture']['events'][len(target['initial_architecture']['events']):]:
            cursor=next(i for i in range(cursor,len(local))if fetch(local[i])and local[i][1]==int(e['pc'],16))+1
            if base+cursor-1<end:scoped_events.append(e)
        base+=len(local)
    raw=args.payload.read_bytes();memory=Memory(first,source,raw)
    arch=m.Architecture(source['words']);arch.restore(first['initial_architecture']);memory.arch=arch;arch.bus=memory
    initial_values=dict(arch.values);initial_inputs=arch.state()['inputs'];initial_domain=arch.domain.state()
    def initial_word(address,width=8):return int.from_bytes(memory.read(address,width),'little')
    old_table=initial_word(0x50ae10);old_capacity=initial_word(0x50ae18,4)
    old_records=[initial_word(old_table+8*i)for i in range(old_capacity)]
    expected=[r for r in rows if r[0]=='w'and not memory.stack(r[2])]
    experiment=dict(hypothesis='actual9C350 count producer reserves the current registry using the factory9B170 helper, real heap allocation, original memcpy/zero, locked publication and real old-table free',
        stages=args.reserve_stages,scope=dict(entry='0x9c350',return_before=hex(ret)),count=count,
        initial_frame=f,initial_architecture=first['initial_architecture'],old_table=hex(old_table),old_capacity=old_capacity,
        RAM_input='only stage42.initial_ram and own payload backing; stage43 provides comparison receipts only',
        architecture='actual algorithm action sites; same-Bus explicit DCZID/ZVA profile and DAIF; no event-list input',
        guest_instructions=0,Unicorn_runs=0,parent_guest_replay=0,allocation_return_services=0,callee_write_replay=0)
    save(args.output/'experiment.json',experiment)
    compressed(args.output/'input-target.json.gz',dict(**experiment,initial_ram=first['initial_ram'],
        original_scope_accesses=rows,original_nonstack_writes=expected))
    library=args.output/'reserve-reference.so';command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
        str(Path(m.__file__).with_suffix('.c')),'-o',str(library)]
    if not args.cached_reference:
        built=subprocess.run(command,text=True,capture_output=True);(args.output/'build.log').write_text(built.stdout+built.stderr)
        assert not built.returncode,built.stderr
    lib=C.CDLL(str(library.resolve()));Read=C.CFUNCTYPE(U,U,C.c_uint)
    Write=C.CFUNCTYPE(None,U,U,U,C.c_uint);Backed=C.CFUNCTYPE(C.c_int,U,C.c_uint)
    lib.runtime_thread_registry_reserve.argtypes=[U,U,U,Read,Write,Backed,Action,C.c_void_p,C.POINTER(ReserveReference)]
    failures=[];writes=[];actions=[]
    @Read
    def read(address,width):
        try:return int.from_bytes(memory.read(address,width),'little')
        except Exception as exc:failures.append(['read',hex(address),repr(exc)]);return 0
    @Write
    def write(address,low,high,width):
        try:
            data=(low|(high<<64)).to_bytes(16,'little')[:width];memory.write(address,data)
            if not memory.stack(address):
                for i in range(0,width,8):part=data[i:i+8];writes.append([address+i,len(part),part.hex()])
        except Exception as exc:failures.append(['write',hex(address),repr(exc)])
    @Backed
    def backed(address,width):
        try:memory.read(address,width);return 1
        except KeyError:return 0
        except Exception as exc:failures.append(['backing',hex(address),repr(exc)]);return 0
    def zva(address,size):
        destinations=[memory.pa(address+j,'w')for j in range(size)]
        if not all(any(base<=pa<base+len(block)for base,block in memory.blocks)for pa in destinations):
            raise KeyError(('missing DC ZVA physical backing',hex(address)))
        # The existing Architecture.geometry/profile and original DC handler
        # own alignment/permission. This adapter commits its preflighted bytes.
        memory.write(address,bytes(size));writes.append([address,size,bytes(size).hex()])
    memory.zva=zva
    @Action
    def action(_,kind,pc,operand,out):
        try:
            word=arch.sites[pc][0]
            if kind==8:assert word==operand
            elif kind==10:assert(pc,word)==(0x93588,0xd50b7423)
            elif kind not in(1,2):raise KeyError(('unsupported reserve architecture action',kind))
            value=arch.operation(pc,word,operand if kind==10 else 0,0)
            actions.append(dict(kind=kind,pc=hex(pc),operand=hex(operand),result=hex(value)));out[0]=value;return 1
        except Exception as exc:failures.append(['architecture',hex(pc),repr(exc)]);return 0
    result=ReserveReference()
    if args.cached_reference:
        observed=load(args.output/'C-target.json.gz');status=observed['status'];restore_result(result,observed['result'])
        failures,writes,actions=observed['failures'],observed['writes'],observed['actions'];arch.restore(observed['architecture'])
        memory.blocks=[(int(r['address'],16),bytearray.fromhex(r['data']))for r in observed['final_ram']]
    else:
        status=lib.runtime_thread_registry_reserve(count,ret,initial_values['daif'],read,write,backed,action,None,C.byref(result))
        compressed(args.output/'C-target.json.gz',dict(status=status,result=plain(result),failures=failures,writes=writes,
            actions=actions,architecture=arch.state(),final_ram=snapshot(memory)))
    assert not failures,failures
    assert(status,result.status,result.returned,result.value,result.stop)==(0,0,1,0,ret),plain(result)
    canonical=split_writes(expected)
    # This Bus records a preflighted DC ZVA as one64-byte architectural
    # operation (mmu_runtime_arena.Memory.zva). The first C adapter receipt
    # logged the same committed bytes individually. Canonicalize only that
    # explicit C operation's own ranges, retaining the raw cached receipt.
    zva_ranges=[(int(a['operand'],16)&~63,(int(a['operand'],16)&~63)+64)for a in actions if a['kind']==10]
    canonical_C=[];index=0
    while index<len(writes):
        row=writes[index];address,width,data=row
        if width==1 and any(lo<=address and address+8<=hi for lo,hi in zva_ranges):
            group=writes[index:index+8]
            assert group==[[address+i,1,'00']for i in range(8)],('atomic ZVA byte receipt',group)
            canonical_C.append([address,8,'00'*8]);index+=8
        else:
            value=bytes.fromhex(data)
            for i in range(0,width,8):part=value[i:i+8];canonical_C.append([address+i,len(part),part.hex()])
            index+=1
    assert canonical_C==[r[2:]for r in canonical],('complete ordered writes',len(canonical_C),len(canonical),
        next(((i,a,b[2:])for i,(a,b)in enumerate(zip(canonical_C,canonical))if a!=b[2:]),None))
    oracle=Memory(first,source,raw)
    for row in expected:oracle.write(row[2],bytes.fromhex(row[4]))
    compared=0
    for (a,data),(b,wanted)in zip(memory.blocks,oracle.blocks,strict=True):
        assert a==b
        if memory.stack(a):continue
        assert data==wanted,('complete nonstack RAM',hex(a));compared+=len(data)
    assert arch.events==first['initial_architecture']['events']+scoped_events
    # The saved43 tail reaches its next codegap without another architecture
    # operation. Include the real DAIFCLR bookkeeping key changed by94708.
    assert arch.events==last['architecture']['events']
    assert arch.values==last['architecture']['values']
    assert arch.inputs==initial_inputs and arch.domain.state()==initial_domain
    assert result.old_table==old_table and result.old_capacity==old_capacity and result.new_capacity==count
    assert initial_word(0x50ae10)==result.new_table and initial_word(0x50ae18,4)==count
    assert [initial_word(result.new_table+8*i)for i in range(old_capacity)]==old_records
    assert all(initial_word(result.new_table+8*i)==0 for i in range(old_capacity,count))
    report=dict(status='PASS_SAME_RESET_REGISTRY_RESERVE_C',scope=experiment['scope'],C=plain(result),
        ordered_nonstack_writes=len(canonical_C),raw_C_write_receipts=len(writes),nonstack_RAM_bytes=compared,architecture_actions=len(actions),
        zva_operations=sum(a['kind']==10 for a in actions),complete_architecture_events_equal=True,
        preserved_registry_records=[hex(v)for v in old_records],old_table_released_by_real_heap=True,
        guest_instructions=0,Unicorn_runs=0,parent_guest_replay=0,allocation_return_services=0,callee_write_replay=0,
        target_saved_before_compare=True)
    save(args.output/'checks.json',report);print(json.dumps(report,indent=2))


def factory_check(args):
    """Only the newly saved9B200 function input; no original runner/UC."""
    import copy
    from mmu_runtime_callbacks_check import Memory,load,save,fetch
    from mmu_runtime_device_mapper_check import compressed,snapshot,split_writes
    from mmu_runtime_device_mapper_check import Action
    from mmu_runtime_device_chain_check import plain
    from mmu_runtime_irq_registration_check import restore_result
    args.output.mkdir(parents=True,exist_ok=True)
    source=load(args.targets/'source.json');target=load(args.targets/(args.factory_stage+'.json.gz'))
    f=target['initial_frame'];assert int(f['pc'],16)==0x9b200
    ret=int(f['x'][30],16);end=next(i for i,r in enumerate(target['accesses'])if fetch(r)and r[1]==ret)
    rows=target['accesses'][:end];memory=Memory(target,source,args.payload.read_bytes())
    expected=[r for r in rows if r[0]=='w'and not memory.stack(r[2])]
    bank=target['initial_architecture'];values=bank['values'];inputs=bank['inputs']
    def actual(name):
        v=values.get(name,inputs.get(name));assert type(v)is int,('same-Bus bank missing',name);return v
    arguments=[int(v,16)for v in f['x'][:6]]
    experiment=dict(hypothesis='the actual pre-adopt worker9B200 ABI uses the same thread algorithm and own reset heap to allocate its record/context/stack, publish registry/ready membership and return to its real caller',
        stage=args.factory_stage,scope=dict(entry='0x9b200',return_before=hex(ret)),initial_frame=f,
        initial_architecture=bank,arguments=arguments,defined_argument_mask=63,
        currentel=actual('currentel'),spsel=actual('spsel'),daif=actual('daif'),
        RAM_input='only this saved stage.initial_ram plus its own payload backing; no later RAM or old constructor object',
        context='constructor fields only; no running GPR/SP snapshot or prior CPU bank imported',
        guest_instructions=0,Unicorn_runs=0,parent_guest_replay=0,allocation_return_services=0)
    save(args.output/'experiment.json',experiment)
    compressed(args.output/'input-target.json.gz',dict(**experiment,initial_ram=target['initial_ram'],
        original_scope_accesses=rows,original_nonstack_writes=expected))
    library=args.output/'factory-reference.so';command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
        str(Path(m.__file__).with_suffix('.c')),'-o',str(library)]
    if not args.cached_reference:
        built=subprocess.run(command,text=True,capture_output=True);(args.output/'build.log').write_text(built.stdout+built.stderr)
        assert not built.returncode,built.stderr
    lib=C.CDLL(str(library.resolve()));Read=C.CFUNCTYPE(U,U,C.c_uint)
    Write=C.CFUNCTYPE(None,U,U,U,C.c_uint);Backed=C.CFUNCTYPE(C.c_int,U,C.c_uint)
    lib.runtime_thread_factory_reference.argtypes=[C.POINTER(U),U,U,U,U,Read,Write,Backed,C.POINTER(FactoryReference)]
    if args.architecture:
        lib.runtime_thread_factory_with_architecture.argtypes=[C.POINTER(U),U,U,U,U,Read,Write,Backed,Action,C.c_void_p,C.POINTER(FactoryReference)]
    arch=m.Architecture(source['words']);arch.restore(bank);arch.bus=memory;memory.arch=arch
    failures=[];writes=[];actions=[]
    @Read
    def read(address,width):
        try:return int.from_bytes(memory.read(address,width),'little')
        except Exception as exc:failures.append(('read',hex(address),repr(exc)));return 0
    @Write
    def write(address,low,high,width):
        try:
            data=(low|(high<<64)).to_bytes(16,'little')[:width];memory.write(address,data)
            if not memory.stack(address):
                for i in range(0,width,8):
                    part=data[i:i+8];writes.append([address+i,len(part),part.hex()])
        except Exception as exc:failures.append(('write',hex(address),repr(exc)))
    @Backed
    def backed(address,width):
        try:memory.read(address,width);return 1
        except KeyError:return 0
        except Exception as exc:failures.append(('backed',hex(address),repr(exc)));return 0
    @Action
    def action(_,kind,pc,operand,out):
        try:
            word=arch.sites[pc][0]
            if kind==8:assert operand==word
            elif kind not in(1,2,9):raise KeyError(('unsupported thread architecture operation',kind,hex(pc)))
            value=arch.operation(pc,word,operand if kind==9 else 0,0)
            actions.append(dict(kind=kind,pc=hex(pc),operand=hex(operand),result=hex(value)));out[0]=value;return 1
        except Exception as exc:failures.append(('architecture',hex(pc),repr(exc)));return 0
    result=FactoryReference()
    if args.cached_reference:
        observed=load(args.output/'C-target.json.gz');status=observed['status'];restore_result(result,observed['result'])
        failures,writes=observed['failures'],observed['writes']
        actions=observed.get('actions',[])
        if 'architecture'in observed:arch.restore(observed['architecture'])
        memory.blocks=[(int(r['address'],16),bytearray.fromhex(r['data']))for r in observed['final_ram']]
    else:
        factory=lib.runtime_thread_factory_with_architecture if args.architecture else lib.runtime_thread_factory_reference
        call=[(U*6)(*arguments),ret,actual('currentel'),actual('spsel'),actual('daif'),read,write,backed]
        if args.architecture:call.extend((action,None))
        status=factory(*call,C.byref(result))
        compressed(args.output/'C-target.json.gz',dict(status=status,result=plain(result),failures=failures,writes=writes,
            actions=actions,architecture=arch.state(),final_ram=snapshot(memory)))
    assert not failures,failures
    assert(status,result.status,result.returned,result.state.stop)==(0,0,1,ret),plain(result)
    canonical=split_writes(expected)
    assert writes==[r[2:]for r in canonical],('C complete ordered nonstack writes',len(writes),len(canonical),
        next(((i,a,b[2:])for i,(a,b)in enumerate(zip(writes,canonical))if a!=b[2:]),None))
    oracle=Memory(target,source,args.payload.read_bytes())
    for row in expected:oracle.write(row[2],bytes.fromhex(row[4]))
    compared=0
    for (a,data),(b,wanted)in zip(memory.blocks,oracle.blocks,strict=True):
        assert a==b
        if memory.stack(a):continue
        assert data==wanted,('complete nonstack RAM',hex(a));compared+=len(data)
    def get(address,width=8):return int.from_bytes(memory.read(address,width),'little')
    original_thread=int.from_bytes(bytes.fromhex(next(r[4]for r in rows if r[0]=='w'and r[1]==0x9b468)),'little')
    assert result.value==result.state.thread==original_thread
    assert get(0xd9e28)==result.state.current and not result.state.tpidrro
    assert result.daif==actual('daif')
    assert get(result.state.thread+0x48)==result.state.context
    if args.architecture:
        for field in ('values','inputs','events','translation_domain'):
            assert arch.state()[field]==target['architecture'][field],('actual C architecture',field)
        assert len(actions)==5
    report=dict(status='PASS_SAME_RESET_WORKER_FACTORY_C',stage=args.factory_stage,scope=experiment['scope'],
        C_result=plain(result),ordered_nonstack_writes=len(writes),nonstack_RAM_bytes=compared,
        args=arguments,currentel=actual('currentel'),spsel=actual('spsel'),daif=result.daif,
        context_constructor_only=True,current_unchanged=True,TPIDRRO_unchanged=True,
        factory_return_value_source='actual9B454 MOV X0,X19 and in-scope9B468 registry write',
        architecture_callback=args.architecture,architecture_actions=actions,
        guest_instructions=0,Unicorn_runs=0,parent_guest_replay=0,allocation_return_services=0,
        target_saved_before_compare=True)
    save(args.output/'checks.json',report);print(json.dumps(report,indent=2))


def original(bus,arch,target,output):
    m.prior.io.restore(bus,target['initial_device_io'],m.prior.FiniteASC)
    result,observed=parent_original(bus,arch,target,output)
    assert bus.device_io.state()==target['device_io'],'independent first-thread Device state'
    return result,observed


def check(args):
    p=m.pool;source=p.read(args.output/'source.json');names=source['runtime_thread_stages']
    assert names,'target not produced'
    targets=[p.read(args.output/(name+'.json.gz'))for name in names];rows=[]
    for index,(name,target)in enumerate(zip(names,targets,strict=True)):
        saved,bus,arch,frame,_=m.restore_checkpoint(args.payload,args.artifact_root,args.output,name)
        assert saved['frame']==target['frame'];cache=args.output/(name+'-oracle.json')
        if cache.exists():oracle=p.read(cache)
        else:
            result,observed=original(bus,arch,target,args.output/(name+'-pcs.gz'))
            oracle=dict(result=result,observed=observed);p.write(cache,oracle)
        assert oracle['observed']==[dict(DCZID_EL0=4,EL=1,model=3)]
        if index:
            assert targets[index-1]['frame']==target['initial_frame']
            assert targets[index-1]['ram_overlay']==target['initial_ram']
        rows.append(dict(stage=name,instructions=oracle['result']['instructions'],Unicorn=oracle))
    if args.oracle_only:
        result=dict(status='PASS_SAVED_FIRST_THREAD_ORIGINAL_STAGES',stages=rows,parent_guest_replay=0)
        p.write(args.output/'original-checks.json',result)
        current=p.read(args.output/'checks.json');current.update(status=result['status'],rows=rows)
        p.write(args.output/'checks.json',current)
        saved=p.read(args.output/'checkpoint.json.gz');saved['check']=current;p.write(args.output/'checkpoint.json.gz',saved)
        print(json.dumps(dict(status=result['status'],instructions=sum(row['instructions']for row in rows))));return
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
        str(Path(m.__file__).with_suffix('.c')),'-o',str(args.output/'reference.so')]
    if not args.cached_reference:
        built=subprocess.run(command,text=True,capture_output=True);(args.output/'build-reference.log').write_text(built.stdout+built.stderr)
        assert not built.returncode,built.stderr
    lib=C.CDLL(str((args.output/'reference.so').resolve()))
    Read=C.CFUNCTYPE(U,U,C.c_uint);Write=C.CFUNCTYPE(None,U,U,U,C.c_uint);Backed=C.CFUNCTYPE(C.c_int,U,C.c_uint)
    lib.runtime_thread_reference.argtypes=[C.POINTER(U),U,U,U,U,Read,Write,Backed,C.POINTER(Reference)]
    first,last=targets[0],targets[-1];initial=m.boot.unpack(first['initial_ram']);final=m.boot.unpack(last['ram_overlay']);expected=dict(initial)
    bus.bytes=expected;arch.restore(first['initial_architecture']);failures=[];writes=[]
    _,stacks=image_layout(args.payload.read_bytes())
    stack=lambda address:any(a<=address<b for a,b,_ in stacks)
    def read(address,width):
        try:return int.from_bytes(b''.join(bus.physical(bus.translate(address+j,'r'),1)for j in range(width)),'little')
        except Exception as exc:failures.append(('read',hex(address),repr(exc)));return 0
    def write(address,lo,hi,width):
        try:
            data=(lo|(hi<<64)).to_bytes(16,'little')[:width]
            for j,value in enumerate(data):
                pa=bus.translate(address+j,'w');assert pa in expected;expected[pa]=value
            #96850 really poisons the first16 bytes of this image's boot
            # stack. Preserve those bytes for subsequent reads, while the
            # complete CPU/stack oracle owns their native write comparison.
            if not stack(address):writes.append([address,width,data.hex()])
        except Exception as exc:failures.append(('write',hex(address),repr(exc)))
    def backed(address,width):
        try:
            for j in range(width):bus.physical(bus.translate(address+j,'r'),1)
            return 1
        except KeyError:return 0
        except Exception as exc:failures.append(('backing',hex(address),repr(exc)));return 0
    def bank(name):
        value=arch.values.get(name,arch.inputs.get(name));assert type(value)is int,('initial bank missing',name);return value
    values=(U*31)(*(int(value,16)for value in first['initial_frame']['x']));reference=Reference()
    if args.cached_reference:
        cached=p.read(args.output/'C-target.json.gz');status=cached['status'];failures=cached['failures'];writes=cached['ordered_writes']
        expected=m.boot.unpack(cached['ram_overlay']);bus.bytes=expected
        for name in FIELDS:setattr(reference,name,int(cached['reference'][name],16))
    else:
        status=lib.runtime_thread_reference(values,int(first['initial_frame']['sp'],16),bank('currentel'),bank('spsel'),bank('daif'),
            Read(read),Write(write),Backed(backed),C.byref(reference))
        p.write(args.output/'C-target.json.gz',dict(status=status,failures=failures,
            reference={name:hex(getattr(reference,name))for name in FIELDS},ordered_writes=writes,ram_overlay=p.pack_overlay({},expected)))
    assert not failures,failures
    assert reference.stop==int(last['frame']['pc'],16),(status,hex(reference.stop),last['frame']['pc'])
    nonstack=lambda ram:{a:b for a,b in ram.items()if not stack(a)}
    assert nonstack(expected)==nonstack(final),'C complete non-stack physical RAM'
    actual=[e[2:]for target in targets for e in target['accesses']if e[0]=='w'and not stack(e[2])]
    assert writes==actual,('C ordered non-stack writes',len(writes),len(actual))
    if last['error']==1:assert reference.missing==int(last['detail'],16)
    else:assert not reference.missing
    architecture=last['architecture'];tpidrro=architecture['values'].get('tpidrro_el0')
    if tpidrro is not None:assert reference.tpidrro==tpidrro
    assert reference.current==int.from_bytes(bytes(final[bus.translate(0xd9e28+j,'r')]for j in range(8)),'little')
    report=dict(status='PASS_SAME_RESET_FIRST_THREAD_PREFIX',stages=rows,
        new_original_instructions=sum(row['instructions']for row in rows),
        C_complete_nonstack_RAM_equal=True,C_ordered_nonstack_writes=len(writes),C_status=status,
        C={name:hex(getattr(reference,name))for name in FIELDS},
        parent_guest_replay=0,new_RAM_inputs=0,new_architecture_inputs=0,allocation_return_services=0,
        foreign_context_or_CPU_imported=False,
        pending=dict(pc=last['frame']['pc'],error=last['error'],detail=last['detail']),
        C_command=command,target_saved_before_check=True)
    p.write(args.output/'independent-checks.json',report);p.write(args.output/'checks.json',report)
    saved=p.read(args.output/'checkpoint.json.gz');saved['check']=report;p.write(args.output/'checkpoint.json.gz',saved)
    experiment=p.read(args.output/'experiment.json');experiment['result']=report;p.write(args.output/'experiment.json',experiment)
    print(json.dumps({key:value for key,value in report.items()if key not in('stages','C_command')},indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for key,default in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),('artifact-root','../recovered-artifacts'),
        ('output','../../ane-mmu-runtime-thread')]:p.add_argument('--'+key,type=Path,default=Path(default))
    p.add_argument('--oracle-only',action='store_true')
    p.add_argument('--cached-reference',action='store_true',help='consume saved C output when only the checker changes')
    p.add_argument('--factory-stage',help='new cached9B200 input; no target execution or original-prefix replay')
    p.add_argument('--architecture',action='store_true',help='execute actual factory architecture call sites through this Bus action callback')
    p.add_argument('--targets',type=Path,default=Path('../../ane-mmu-runtime-peripherals'))
    p.add_argument('--reserve-stages',nargs='+',help='new cached9C350 input and actual free continuation')
    p.add_argument('--adopt-prefix',action='store_true',help='only independent C against the saved actual7C14 stages; no guest/Unicorn')
    p.add_argument('--accounting-resume',action='store_true',help='only independent C from the saved new94644 counter Frame')
    p.add_argument('--irq-accounting-resume',action='store_true',help='only independent C from the saved IRQ-accounting end counter Frame')
    p.add_argument('--request-resume',action='store_true',help='only independent C from the saved IRQ-accounting start Frame to first SVC')
    args=p.parse_args()
    (accounting_resume_check if args.accounting_resume or args.irq_accounting_resume or args.request_resume else adopt_prefix_check if args.adopt_prefix else reserve_check if args.reserve_stages else factory_check if args.factory_stage else check)(args)
