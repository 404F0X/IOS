"""Second same-reset mailbox lifecycle: new C composition, cached native only."""
from __future__ import annotations
import argparse,copy,ctypes as C,json,subprocess
from pathlib import Path
from mmu_runtime_callbacks_check import Memory,load,save,fetch,image
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed,snapshot,split_writes
from mmu_runtime_device_chain_check import plain
from mmu_runtime_mailbox_controller_check import Result,Invoke,Call
from mmu_runtime_irq_registration_check import restore_result
from mmu_runtime_sync_check import Result as SyncResult
from mmu_runtime_callback_vector_check import Result as VectorResult
from mmu_tlbi import Domain
from mmu_at import translate_s1e1r
from mmu_runtime_peripherals import FiniteASC
import mmu_runtime_io as io


def check(args):
    args.output.mkdir(parents=True,exist_ok=True)
    source=load(args.targets/'source.json');raw=args.payload.read_bytes()
    names=['actual-finite-device-caller-'+n for n in ('18-code-9a97c','19-code-a3bcc','20-code-9f4e8',
        '21-mailbox-write-a56e4','22-irq-observation-97acc','23-irq-observation-97acc')]
    targets=[load(args.targets/(n+'.json.gz'))for n in names];initial,last=targets[0],targets[-1]
    end=next(i for i,r in enumerate(last['accesses'])if fetch(r)and r[1]==0x9e544)
    rows=[r for t in targets[:-1]for r in t['accesses']]+last['accesses'][:end]
    memory=Memory(initial,source,raw);expected=[r for r in rows if r[0]=='w'and not memory.stack(r[2])]
    admitted_io=copy.deepcopy(initial['initial_device_io'])
    admitted_io['port']['continuation_transactions']=copy.deepcopy(last['initial_device_io']['port']['continuation_transactions'])
    assert admitted_io['port']['position']==54
    assert len(admitted_io['port']['continuation_transactions'])==5
    segments,_=image(raw)
    def word(pc):
        segment=next(s for s in segments if s[1]<=pc and pc+4<=s[1]+s[3])
        offset=segment[2]+pc-segment[1];return int.from_bytes(raw[offset:offset+4],'little')
    pcs=[0x98238,0x9823c,0x98240,0xa5068,0xa506c,0x9e534,0x9e538,0x9e53c,0x9e540,
        0xa512c,0xa5130,0xa5134,0xa5138,0xa513c,0xa5140]
    dictionary={int(w[0],16):w for w in source['words']}
    bindings=[dictionary[pc]for pc in pcs]
    assert all(bytes.fromhex(dictionary[pc][1])==word(pc).to_bytes(4,'little')for pc in pcs)
    assert all(any(fetch(r)and r[1]==pc for r in rows)for pc in pcs)
    def signed(value,bits):return value-(1<<bits)if value>>(bits-1)else value
    adr=word(0x9e538)
    receiver=0x9e538+signed((((adr>>5)&0x7ffff)<<2)|((adr>>29)&3),21)
    wrapper=0x9e540+4*signed(word(0x9e540)&0x3ffffff,26)
    return_pc=0x9e540+4;command=(word(0xa513c)>>5)&0xffff
    assert(receiver,wrapper,return_pc,command)==(0xda460,0xa512c,0x9e544,1)
    assert word(0xa5130)==0xaa1f03e2 and word(0xa5134)==0xaa1f03e3
    assert word(0x98238)==0x2a1f03e0 # actual initializer MOV W0,WZR
    f=initial['initial_frame'];first_object=int(f['x'][0],16);first_return=int(f['x'][30],16)
    first_saved_return=int.from_bytes(memory.read(int(f['sp'],16)+24,8),'little')
    vptr=int.from_bytes(memory.read(receiver,8),'little');entry=int.from_bytes(memory.read(vptr,8),'little')
    assert(first_object,first_return,first_saved_return,vptr,entry)==(0xda420,0x98238,0x9e534,0xcdb08,0x97b84)
    registers=(U*31)();registers[0]=receiver;registers[1]=command;registers[2]=registers[3]=0;registers[30]=return_pc
    experiment=dict(hypothesis='same-Bus real signal/post completes the first initializer, actual caller words produce the second mailbox command1 ABI, and real C mapper/callback-vector/heap/IRQ/signal algorithms complete that initializer',
        stages=names,scope='stage18 current9A97C through first second-mailbox return9E544; later96C14 excluded',
        initial_frame=f,initial_architecture=initial['initial_architecture'],initial_device_io=initial['initial_device_io'],
        execution_profile=dict(name='RUNTIME_SYNC_SERIALIZED_SINGLE_PE',value=1,native=False,source='explicit serialized single-PE C composition'),
        additional_Device_input=admitted_io['port']['continuation_transactions'],Device_input_source=names[-1]+'.initial_device_io.port.continuation_transactions',
        Device_initial_position=54,Device_read_occurrences='two separate read0 transactions, each consumed once; no persistent readback register',
        ordinary_caller_word_bindings=bindings,second_caller_ABI=dict(receiver=hex(receiver),command=command,X2=0,X3=0,defined_mask=15,return_PC=hex(return_pc),vptr=hex(vptr),entry=hex(entry)),
        first_initializer_tail='actual MOVW0,0 plus own saved LR at SP+18 leads to9E534 before ADR/BL wrapper; no ordinary-memory write',
        RAM_input='only stage18.initial_ram and own payload file backing; future stages supply only explicit Device admission and comparison receipts',
        register_scope='function arguments only; zero-filled unused C register-array elements are undefined ABI slots, not a NativeFrame',
        new_guest_instructions=0,Unicorn_runs=0,parent_guest_replay=0,new_RAM_inputs=0,foreign_RAM_imported=0,allocation_return_services=0,callee_write_replay=0)
    save(args.output/'experiment.json',experiment)
    compressed(args.output/'input-target.json.gz',dict(**experiment,initial_ram=initial['initial_ram'],
        original_scope_accesses=rows,original_nonstack_writes=expected,later_native_frame=last['frame'],
        later_native_error=last['error'],later_native_detail=last['detail']))
    cdir=Path(__file__).parent;library=args.output/'lifecycle.so'
    if not args.cached:
        commandline=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[str(cdir/n)for n in
            ('mmu_runtime_mailbox_controller.c','mmu_runtime_device_mapper.c','mmu_runtime_sync.c','mmu_runtime_callback_vector.c')]+['-o',str(library)]
        built=subprocess.run(commandline,text=True,capture_output=True);(args.output/'build.log').write_text(built.stdout+built.stderr)
        assert built.returncode==0,built.stderr
    lib=C.CDLL(str(library.resolve()))
    lib.runtime_mailbox_controller.argtypes=[C.POINTER(Bus),C.POINTER(U),U,U,U,U,Invoke,C.c_void_p,C.POINTER(Result)]
    lib.runtime_sync_reference.argtypes=[C.POINTER(Bus),U,U,U,C.c_uint,C.POINTER(SyncResult)]
    lib.runtime_callback_vector_register.argtypes=[C.POINTER(Bus),U,U,U,C.POINTER(VectorResult)]
    memory.arch.inputs=copy.deepcopy(initial['initial_architecture']['inputs'])
    memory.arch.domain=domain=Domain.restore(initial['initial_architecture']['translation_domain'])
    memory.pc=0;memory.code={};memory.accesses=[];memory.walk_count=0;memory.mmio_writes=[]
    io.restore(memory,admitted_io,FiniteASC)
    writes=[];actions=[];strict=[];errors=[];invokes=[];sync_calls=[];vector_calls=[]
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
            else:raise KeyError(('unsupported lifecycle architecture operation',kind))
            actions.append(dict(kind=kind,pc=hex(pc),operand=hex(operand),result=hex(value)));out[0]=value;return 1
        except KeyError as exc:strict.append(dict(kind='action',pc=hex(pc),address=hex(operand),width=0,reason=str(exc)));return 0
        except Exception as exc:errors.append(['action',str(exc)]);return 0
    bus=Bus(None,read,physical,write,action)
    def signal(object,ret):
        out=SyncResult();status=lib.runtime_sync_reference(C.byref(bus),object,ret,memory.arch.values['daif'],1,C.byref(out))
        sync_calls.append(dict(status=status,result=plain(out),execution_profile=1));return out
    @Invoke
    def invoke(_,call,out):
        call=call.contents;invokes.append(plain(call))
        if call.target==0x9a97c:
            result=signal(call.arguments[0],call.return_pc)
        elif call.target==0xa3bcc:
            result=VectorResult();status=lib.runtime_callback_vector_register(C.byref(bus),call.arguments[0],call.arguments[1],call.return_pc,C.byref(result))
            vector_calls.append(dict(call=plain(call),status=status,result=plain(result)))
        else:out[0].status=4;out[0].stop=call.target;return 0
        for field in ('value','stop','missing','width','status','returned'):setattr(out[0],field,getattr(result,field))
        return int(result.status==0 and result.returned)
    result=Result()
    if args.cached:
        observed=load(args.output/'C-observed.json.gz');status=observed['status'];restore_result(result,observed['result'])
        writes,actions,strict,errors,invokes,sync_calls,vector_calls=(observed[k]for k in
            ('writes','architecture_actions','strict','errors','invokes','sync_calls','vector_calls'))
        memory.blocks=[(int(r['address'],16),bytearray.fromhex(r['data']))for r in observed['final_ram']]
        memory.arch.values=copy.deepcopy(observed['architecture_values'])
        memory.arch.domain=domain=Domain.restore(observed['translation_domain']);io.restore(memory,observed['device_io'],FiniteASC)
        memory.accesses=copy.deepcopy(observed['Device_accesses']);memory.mmio_writes=copy.deepcopy(observed['Device_writes'])
    else:
        first=signal(first_object,first_return)
        if first.status==0 and first.returned:
            status=lib.runtime_mailbox_controller(C.byref(bus),registers,entry,memory.arch.values['ttbr0_el1'],memory.arch.values['daif'],0,invoke,None,C.byref(result))
        else:status=first.status
        compressed(args.output/'C-observed.json.gz',dict(status=status,result=plain(result),writes=writes,architecture_actions=actions,
            strict=strict,errors=errors,invokes=invokes,sync_calls=sync_calls,vector_calls=vector_calls,
            first_return_state=dict(sync_return=first_return,initializer_return_PC=first_saved_return,initializer_W0=0),
            second_return_state=dict(value=result.value,stop=result.stop,returned=result.returned),
            final_ram=snapshot(memory),architecture_values=memory.arch.values,translation_domain=domain.state(),
            device_io=memory.device_io.state(),Device_accesses=memory.accesses,Device_writes=memory.mmio_writes))
    assert not errors and not strict,(errors,strict)
    assert(status,result.status,result.returned,result.value,result.stop)==(0,0,1,0,0x9e544),plain(result)
    assert result.mapper_calls==2 and result.irq_calls==5 and result.irq_allocations==9
    assert len(sync_calls)==2 and [r['result']['object']for r in sync_calls]==[0xda420,0xda500]
    for receipt in sync_calls:
        out=receipt['result'];assert(out['status'],out['returned'],out['observed'],out['desired'],out['cas_stored'],out['value'])==(0,1,0,1,1,0x20001)
    assert len(vector_calls)==1 and len(invokes)==2
    vector=vector_calls[0];assert vector['call']==dict(pc=0x98468,target=0xa3bcc,arguments=[0x98530,receiver,0,0],defined_argument_mask=3,return_pc=0x9846c)
    assert(vector['result']['status'],vector['result']['returned'],vector['result']['old_buffer'],vector['result']['new_buffer'],
        vector['result']['new_capacity'],vector['result']['count'],vector['result']['allocations'])==(0,1,0,0xd8e50,12,1,1)
    canonical=split_writes(expected);assert len(writes)==len(canonical),(len(writes),len(canonical))
    for i,(actual,wanted)in enumerate(zip(writes,canonical,strict=True)):
        assert actual[2:]==wanted[2:],('ordered store',i,actual,wanted)
        heap_site=0x9a17c<=wanted[1]<0x9a4bc or 0x9baa8<=wanted[1]<0x9bb30 or 0x9b964<=wanted[1]<0x9b980
        assert actual[1]==wanted[1]or actual[1]==0 and heap_site,('store PC',i,actual,wanted)
    oracle=Memory(initial,source,raw)
    device_addresses={r['VA']for r in admitted_io['port']['continuation_transactions']}
    for row in expected:
        if row[2]not in device_addresses:oracle.write(row[2],bytes.fromhex(row[4]))
        else:assert memory.device_io.request(row[2],row[3],'w')['MAIR']==0
    compared=0
    for (base,block),(other,wanted)in zip(memory.blocks,oracle.blocks,strict=True):
        assert base==other
        if any(a<=base and base+len(block)<=b for a,b,_ in memory.stacks):continue
        assert block==wanted,('complete scoped nonstack RAM',hex(base));compared+=len(block)
    assert compared==6348464
    assert memory.arch.values==last['architecture']['values']and domain.state()==last['architecture']['translation_domain']
    events=[e for t in targets for e in t['architecture']['events'][len(t['initial_architecture']['events']):]]
    expected_actions=[dict(kind=1,pc=e['pc'],operand=e['value'],result='0x0')for e in events if e['mnemonic']=='msr']
    assert all(e['pc']in ('0x9466c','0x94670')for e in events)and actions==expected_actions
    assert memory.device_io.state()==last['device_io']and memory.device_io.port.state()['position']==59
    native_device=[r for r in rows if r[0]in ('r','w')and not fetch(r)and r[2]in device_addresses]
    assert[list(r)for r in memory.accesses]==native_device and len(native_device)==5
    assert len(memory.mmio_writes)==3
    def get(address,width=8):return int.from_bytes(memory.read(address,width),'little')
    assert[get(0xda460+o)for o in (8,0x70,0xa0)]==[0x2e0004000,0x2e0008000,1]
    record=vector['result']['new_buffer']+(vector['result']['count']<<4)
    assert[get(record+o)for o in (0,8)]==[0x98530,receiver]
    report=dict(status='PASS_CACHED_SECOND_MAILBOX_COMPLETE_C_LIFECYCLE',entry='stage18 saved9A97C',second_receiver=hex(receiver),
        first_signal='DA420:0->1',second_signal='DA500:0->1',function_return_PC=hex(result.stop),function_W0=result.value,
        mapper_calls=result.mapper_calls,primary_VA=hex(get(receiver+8)),optional_region_VA=hex(get(receiver+0x70)),
        callback_vector_buffer=hex(vector['result']['new_buffer']),callback_vector_record=hex(record),callback_vector_capacity=12,callback_vector_count=1,
        callback_vector_real_allocations=1,IRQ_calls=result.irq_calls,IRQ_real_heap_allocations=result.irq_allocations,
        ordered_nonstack_stores=len(expected),canonical_C_stores=len(writes),complete_nonstack_RAM_bytes=compared,
        complete_architecture_bank=True,complete_translation_domain=True,architecture_actions=len(actions),
        Device_initial_position=54,Device_final_position=59,new_Device_reads=2,new_Device_writes=3,independent_read_occurrences=True,
        cached_original_fetch_rows=sum(fetch(r)for r in rows),later_scope_excluded=last['frame']['pc'],
        new_guest_instructions=0,Unicorn_runs=0,parent_guest_replay=0,new_RAM_inputs=0,foreign_RAM_imported=0,
        allocation_return_services=0,callee_write_replay=0)
    save(args.output/'checks.json',report);print(json.dumps(report))


if __name__=='__main__':
    p=argparse.ArgumentParser();q=Path(__file__).resolve().parents[4]
    p.add_argument('--targets',type=Path,default=q/'ane-mmu-runtime-peripherals')
    p.add_argument('--payload',type=Path,default=Path(__file__).resolve().parents[3]/'recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload')
    p.add_argument('--output',type=Path,default=q/'ane-mmu-runtime-mailbox-lifecycle')
    p.add_argument('--cached',action='store_true');check(p.parse_args())
