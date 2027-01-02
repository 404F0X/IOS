"""96C14 controller C against saved original stages; no guest runner."""
from __future__ import annotations
import argparse,copy,ctypes as C,json,subprocess
from pathlib import Path
from mmu_runtime_callbacks_check import Memory,load,fetch
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,Result as MapperResult,compressed,snapshot,split_writes
from mmu_runtime_device_chain_check import plain
from mmu_tlbi import Domain
from mmu_at import translate_s1e1r
import resource_pool as pool
from mmu_runtime_peripherals import Architecture,FiniteASC
import mmu_runtime_io as io

class HeapResult(C.Structure):
    _fields_=[(n,U)for n in 'heap extent_base extent_size sentinel allocation allocation_size stop missing missing_size'.split()]
class CallbackResult(C.Structure):
    _fields_=[(n,U)for n in 'x0 head_slot node existing_nodes stop_pc stop_address'.split()]+[('completed',C.c_uint32),('stop_kind',C.c_uint32)]
class Call(C.Structure):
    _fields_=[('pc',U),('target',U),('arguments',U*4),('defined_argument_mask',U),('return_pc',U)]
class Callee(C.Structure):
    _fields_=[(n,U)for n in 'value stop missing width'.split()]+[('status',C.c_uint),('returned',C.c_uint)]
Invoke=C.CFUNCTYPE(C.c_int,C.c_void_p,C.POINTER(Call),C.POINTER(Callee))
class Result(C.Structure):
    _fields_=[('mapper',MapperResult),('heap',HeapResult),('callback',CallbackResult),('pending',Call)]+[
        (n,U)for n in 'value stop missing width daif reads writes actions allocations calls'.split()]+[('status',C.c_uint),('returned',C.c_uint)]


def check(args):
    args.output.mkdir(parents=True,exist_ok=True)
    names=args.stage or ['actual-finite-device-caller-24-code-96c14']
    targets=[load(args.targets/(n+'.json.gz'))for n in names];first,last=targets[0],targets[-1]
    assert int(first['initial_frame']['pc'],16)==args.entry
    for earlier,later in zip(targets,targets[1:]):
        assert earlier['frame']==later['initial_frame']
    source=load(args.targets/'source.json');raw=args.payload.read_bytes();memory=Memory(first,source,raw)
    admissions=[]
    if args.admit_cold_file:
        memory.ranges=copy.deepcopy(memory.ranges)
        for key in ('peripheral_cold_power_word','peripheral_cold_tunables'):
            declaration=source[key];address=int(declaration['PA'],16);size=declaration['size']
            data=bytes.fromhex(declaration['data']);offset=int(declaration['fileoff'],16)
            assert declaration['native_observation']is False and declaration['relocations']==[0,0]
            assert len(data)==size and raw[offset:offset+size]==data
            assert not any(base<address+size and address<base+len(block)for base,block in memory.blocks)
            if [address,address+size]not in memory.ranges:memory.ranges.append([address,address+size])
            admissions.append(dict(source_key=key,PA=hex(address),size=size,fileoff=hex(offset),
                native_observation=False,input='same target unpatched cold file; no RAM from later stage'))
    memory.arch=Architecture(source['words']);memory.arch.restore(first['initial_architecture']);memory.arch.bus=memory
    domain=memory.arch.domain
    service_admissions=[]
    admitted_io=copy.deepcopy(first.get('initial_device_io'))
    if args.admit_new_services:
        # Declarations alone are advanced to the final input set. Runtime
        # positions/transactions and all RAM remain at the first Frame.
        for target in targets[1:]:
            for key,value in target['initial_architecture']['inputs'].items():
                if key in('private_sysreg_observations','private_sysreg_write_sinks'):
                    declaration_list='observations'if key=='private_sysreg_observations'else'writes'
                    old=memory.arch.inputs.get(key)
                    if old is None:
                        old=copy.deepcopy(value);old['position']=0;old['transactions']=[]
                        memory.arch.inputs[key]=old
                    else:
                        assert value[declaration_list][:len(old[declaration_list])]==old[declaration_list]
                        old[declaration_list]=copy.deepcopy(value[declaration_list])
                elif key not in memory.arch.inputs:
                    memory.arch.inputs[key]=copy.deepcopy(value)
                    service_admissions.append(dict(kind='explicit architecture input',name=key,value=value))
                else:assert memory.arch.inputs[key]==value,('input changed',key)
            new_io=target.get('initial_device_io')
            if new_io is not None:
                assert admitted_io is not None and new_io['version']==admitted_io['version']
                old=admitted_io['port'];new=new_io['port']
                assert new['kind']==old['kind'] and new['native_observation']is False
                for key,value in new.items():
                    if key in ('position','transactions'):continue
                    if key in old and isinstance(value,list):assert value[:len(old[key])]==old[key],('port declaration changed',key)
                    elif key in old:assert value==old[key],('port declaration changed',key)
                    old[key]=copy.deepcopy(value)
        plan=memory.arch.inputs.get('private_sysreg_observations')
        if plan:service_admissions.append(dict(kind='independent private register observations',observations=plan['observations']))
        sink=memory.arch.inputs.get('private_sysreg_write_sinks')
        if sink:service_admissions.append(dict(kind='finite private register write sinks',writes=sink['writes']))
    memory.pc=0;memory.code={};memory.accesses=[];memory.walk_count=0;memory.mmio_writes=[]
    if admitted_io is not None:io.restore(memory,admitted_io,FiniteASC)
    initial_architecture_events=len(memory.arch.events)
    rows=[row for t in targets for row in t['accesses']]
    scope_return=None;excluded_postlude=[]
    if args.until_return:
        assert args.entry==0x96c14
        scope_return=int(first['initial_frame']['x'][30],16)
        boundary=next(i for i,row in enumerate(rows)if fetch(row)and row[1]==scope_return)
        excluded_postlude=rows[boundary:];rows=rows[:boundary]
        before_last=sum(len(t['accesses'])for t in targets[:-1]);cut=boundary-before_last
        assert 0<=cut<len(last['accesses'])
        delta=last['architecture']['events'][len(last['initial_architecture']['events']):]
        consumed=0
        for row in last['accesses'][:cut]:
            if fetch(row)and consumed<len(delta)and row[1]==int(delta[consumed]['pc'],16):consumed+=1
        assert consumed==len(delta),'post-return architecture events require a separate scope snapshot'
    expected=[row for row in rows if row[0]=='w'and not memory.stack(row[2])]
    expected_memory=None
    if scope_return is not None:
        # Reconstruct the original boundary from original ordered writes, not
        # the later final RAM or any C output. This input has no Device writes.
        expected_memory=Memory(first,source,raw);expected_memory.ranges=copy.deepcopy(memory.ranges)
        expected_memory.arch.inputs=copy.deepcopy(memory.arch.inputs)
        expected_memory.arch.values=copy.deepcopy(first['initial_architecture']['values'])
        expected_memory.arch.domain=Domain.restore(first['initial_architecture']['translation_domain'])
        binding=io.Binding(expected_memory)
        for row in expected:
            expected_memory.pc=row[1]
            assert binding.request(row[2],row[3],'w')is None,'Device write requires explicit scope-port reconstruction'
            expected_memory.write(row[2],bytes.fromhex(row[4]))
        compressed(args.output/'original-return-scope.json.gz',dict(
            entry=first['initial_frame'],return_PC=hex(scope_return),return_boundary='before first fetch of actual initial X30',
            stages=names,original_accesses=rows,excluded_postreturn_accesses=len(excluded_postlude),
            original_initial_RAM=first['initial_ram'],original_boundary_RAM=snapshot(expected_memory),
            RAM_provenance='only initial same-Bus RAM plus original in-scope ordered writes; no later RAM',
            architectural_boundary='last saved architecture: no successful architecture events after return',
            source_native_missing_frame=last['frame'],guest_runs=0,Unicorn_runs=0))
    pool.write(args.output/'experiment.json',dict(
        hypothesis=('actual96C14 command1 executes its real mapper/tuning/callback/heap, consumes independent private-register and Device observations, and performs the actual serialized setter'if args.admit_new_services else'actual96C14 command1 produces6MiB region length and executes its real mapper/tuning/callback/heap to the saved strict dependency'),
        stages=names,initial_frame=first['initial_frame'],native_stop=hex(scope_return)if scope_return is not None else last['frame']['pc'],
        return_boundary=scope_return,excluded_postreturn_accesses=len(excluded_postlude),
        native_error=last['error'],native_detail=last['detail'],
        APIs='same-Bus mapper/heap/callback implementations; no saved-output callee replay',
        new_guest_instructions=0,Unicorn_runs=0,parent_guest_replay=0,new_RAM_inputs=0,cold_file_declarations=admissions,service_declarations=service_admissions))
    compressed(args.output/'input-target.json.gz',dict(initial_ram=first['initial_ram'],
        original_accesses=rows,native_frame=last['frame'],initial_architecture=first['initial_architecture'],
        admitted_architecture_inputs=memory.arch.inputs,admitted_device_io=admitted_io))
    library_path=args.output/'reference.so'
    if not library_path.exists():
        directory=Path(__file__).parent
        command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[
            str(directory/name)for name in ('mmu_runtime_cache_controller.c','mmu_runtime_device_mapper.c','mmu_runtime_callbacks.c','mmu_runtime_timer.c')]+['-o',str(library_path)]
        built=subprocess.run(command,text=True,capture_output=True)
        (args.output/'build.log').write_text(built.stdout+built.stderr);assert built.returncode==0,built.stderr
    library=C.CDLL(str(library_path.resolve()))
    library.runtime_cache_controller.argtypes=[C.POINTER(Bus),C.POINTER(U),U,U,Invoke,C.c_void_p,C.POINTER(Result)]
    library.runtime_cache_controller_resume96c64.argtypes=[C.POINTER(Bus),U,U,U,U,Invoke,C.c_void_p,C.POINTER(Result)]
    writes=[];actions=[];strict=[];errors=[];calls=[]
    @Read
    def read(_,pc,address,width,value):
        memory.pc=pc
        try:value[0]=int.from_bytes(memory.read(address,width),'little');return 1
        except KeyError as exc:strict.append(dict(kind='read',pc=hex(pc),address=hex(address),width=width,reason=str(exc)));return 0
        except Exception as exc:errors.append(['read',str(exc)]);return 0
    @Read
    def physical(_,pc,address,width,value):
        try:value[0]=int.from_bytes(memory.physical(address,width),'little');return 1
        except Exception as exc:errors.append(['physical',str(exc)]);return 0
    @Write
    def write(_,pc,address,width,value):
        memory.pc=pc
        try:
            data=int(value).to_bytes(width,'little');memory.write(address,data)
            writes.append(['w',pc,address,width,data.hex()]);return 1
        except KeyError as exc:strict.append(dict(kind='write',pc=hex(pc),address=hex(address),width=width,reason=str(exc)));return 0
        except Exception as exc:errors.append(['write',str(exc)]);return 0
    @Action
    def action(_,kind,pc,operand,out):
        try:
            value=0
            if kind==1:memory.arch.values['daif']|=operand<<6;memory.arch.values['daifset']=operand
            elif kind==2:memory.arch.values['daif']&=~(operand<<6);memory.arch.values['daifclr']=operand
            elif kind==3:domain.dsb('sy')
            elif kind==4:domain.isb()
            elif kind==5:value=translate_s1e1r(memory,memory.arch,operand);memory.arch.values['par_el1']=value
            elif kind==6:domain.vmalle1is(pc)
            elif kind==7:domain.vaale1is(operand,pc)
            elif kind==8:value=memory.arch.operation(pc,operand,0,0)
            elif kind==9:value=memory.arch.operation(pc,memory.arch.sites[pc][0],operand,0)
            else:raise KeyError(('unsupported architecture action',kind))
            actions.append(dict(kind=kind,pc=hex(pc),operand=hex(operand),result=hex(value)));out[0]=value;return 1
        except KeyError as exc:strict.append(dict(kind='action',pc=hex(pc),address=hex(operand),width=8 if kind==8 else 0,reason=str(exc)));return 0
        except Exception as exc:errors.append(['action',str(exc)]);return 0
    @Invoke
    def invoke(_,call,out):
        calls.append(plain(call[0]));out[0].status=4;out[0].stop=call[0].target;return 0
    bus=Bus(None,read,physical,write,action);result=Result();bank=memory.arch.values
    registers=(U*31)(*(int(x,16)for x in first['initial_frame']['x']))
    if args.cached:
        from mmu_runtime_irq_registration_check import restore_result
        observed=load(args.output/'C-observed.json.gz');restore_result(result,observed['result']);status=observed['status']
        writes,actions,strict,errors,calls=(observed[key]for key in ('writes','actions','strict','errors','calls'))
        memory.blocks=[(int(row['address'],16),bytearray.fromhex(row['data']))for row in observed['final_RAM']]
        memory.arch.values=copy.deepcopy(observed['architecture_values']);domain=memory.arch.domain=Domain.restore(observed['translation_domain'])
        if 'architecture_inputs'in observed:memory.arch.inputs=copy.deepcopy(observed['architecture_inputs'])
        if 'architecture_events'in observed:memory.arch.events=copy.deepcopy(observed['architecture_events'])
        if 'device_io'in observed:io.restore(memory,observed['device_io'],FiniteASC)
        # The prior observer saved the PSTATE effect but omitted its named
        # DAIFSet alias. Recover that bookkeeping from emitted C actions.
        for event in actions:
            if event['kind']in(1,2):memory.arch.values['daifset'if event['kind']==1 else'daifclr']=int(event['operand'],16)
        observed['architecture_values']=memory.arch.values
        observed['observer_fix']='named DAIFSet/DAIFClr alias metadata from saved emitted C actions; C/guest replay0'
    elif args.entry==0x96c14:
        status=library.runtime_cache_controller(C.byref(bus),registers,bank['ttbr0_el1'],bank['daif'],invoke,None,C.byref(result))
    else:
        assert args.entry==0x96c64
        saved_lr=int.from_bytes(memory.read(int(first['initial_frame']['sp'],16)+0x18,8),'little')
        status=library.runtime_cache_controller_resume96c64(C.byref(bus),registers[19],saved_lr,bank['ttbr0_el1'],bank['daif'],invoke,None,C.byref(result))
    if not args.cached:
        observed=dict(status=status,result=plain(result),errors=errors,strict=strict,writes=writes,actions=actions,calls=calls,
            final_RAM=snapshot(memory),architecture_values=memory.arch.values,translation_domain=domain.state(),
            architecture_inputs=memory.arch.inputs,architecture_events=memory.arch.events,
            device_io=None if admitted_io is None else memory.device_io.state())
    compressed(args.output/'C-observed.json.gz',observed)
    assert not errors,errors
    if scope_return is not None:
        assert (result.stop,status,result.returned,result.value)==(scope_return,0,1,0),plain(result)
    else:
        assert result.stop==int(last['frame']['pc'],16),(plain(result),last['frame']['pc'])
        if last['error']==1:assert(status,result.missing)==(1,int(last['detail'],16)),plain(result)
        if last['error']==3:assert(status,result.missing)==(3,int(last['detail'],16)),plain(result)
    wanted=split_writes(expected)
    assert len(writes)==len(wanted),('ordered nonstack store count',len(writes),len(wanted))
    for index,(actual,original)in enumerate(zip(writes,wanted,strict=True)):
        assert actual[2:]==original[2:],('ordered nonstack store',index,actual,original)
        generic=0x9a17c<=original[1]<0x9a4bc or 0x9baa8<=original[1]<0x9bb30 or 0x9b964<=original[1]<0x9b980
        assert actual[1]==original[1]or actual[1]==0 and generic,('original store PC',index,actual,original)
    final=({base:bytes(block)for base,block in expected_memory.blocks}if expected_memory is not None else{int(row['address'],16):bytes.fromhex(row['data'])for row in last['ram_overlay']});compared=0
    for base,block in memory.blocks:
        if any(a<=base and base+len(block)<=b for a,b,_ in memory.stacks):continue
        assert bytes(block)==final[base],('complete nonstack RAM',hex(base));compared+=len(block)
    assert memory.arch.values==last['architecture']['values']
    assert domain.state()==last['architecture']['translation_domain']
    if args.admit_new_services:
        assert memory.arch.inputs==last['architecture']['inputs'],('architecture input/observation state',memory.arch.inputs,last['architecture']['inputs'])
        relevant=lambda e:e.get('mnemonic')in('mrs','msr')and any(name in e.get('operands','')for name in ('s3_7_c15_c4_6','s3_5_c15_c7_0','midr_el1','mpidr_el1'))
        assert [e for e in memory.arch.events[initial_architecture_events:]if relevant(e)]==[e for t in targets for e in t['architecture']['events'][len(t['initial_architecture']['events']):]if relevant(e)]
        if admitted_io is not None:assert memory.device_io.state()==last['device_io'],('complete Device port',memory.device_io.state(),last['device_io'])
    report=dict(status='PASS_CACHED_96C14_INDEPENDENT_SYSREG_DEVICE_AND_REAL_SETTER'if args.admit_new_services else'PASS_CACHED_96C14_TUNING_CALLBACK_HEAP_TO_PRIVATE_MRS'if args.admit_cold_file else'PASS_CACHED_96C14_REAL_MAPPER_STRICT_POWER_WORD'if args.entry==0x96c14 else'PASS_CACHED_96C64_REAL_TUNING_PREFIX',stages=names,
        pending=dict(pc=hex(result.stop),address=hex(result.missing),width=result.width,C_status=status),
        returned=bool(result.returned),return_PC=scope_return,excluded_postreturn_accesses=len(excluded_postlude),
        mapped_VA=hex(result.mapper.value),mapped_pages=result.mapper.pages,mapped_length=hex(0x600000),
        canonical_ordered_nonstack_stores=len(writes),complete_nonstack_RAM_bytes=compared,
        complete_architecture_values_equal=True,complete_translation_domain_equal=True,architecture_actions=len(actions),
        complete_architecture_input_consumption_equal=bool(args.admit_new_services),
        private_and_CPU_register_events_equal=bool(args.admit_new_services),complete_Device_port_equal=bool(args.admit_new_services and admitted_io is not None),
        allocations=result.allocations,virtual_calls=result.calls,target_saved_before_C=True,cold_file_declarations=admissions,
        service_declarations=service_admissions,Device_transactions=None if admitted_io is None else memory.device_io.port.state()['position'],
        new_guest_instructions=0,Unicorn_runs=0,parent_guest_replay=0,new_RAM_inputs=0)
    pool.write(args.output/'checks.json',report);print(json.dumps(report,indent=2))




def command_check(args):
    """New finite software component ABIs, never the saved reset Bus."""
    import sys
    sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'ane'))
    from ane_inspect import macho
    from ipc_buffer_validation import read_va
    from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
    from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
    from unicorn import arm64_const as A
    from mmu_runtime_timer_check import pack,unpack
    directory=args.output/('active-accounting'if args.active_accounting else'commands');directory.mkdir(parents=True,exist_ok=True)
    raw=args.payload.read_bytes();image=macho(raw)
    text_segments=[dict(seg,vmaddr=int(seg['vmaddr'],16))for seg in image['segments']if seg['name']=='__TEXT']
    windows=((0x96c14,0x970c8),(0x97194,0x9739c),(0x951c0,0x95460),
             (0x968a4,0x968f4),(0x94660,0x94718),(0xa3cc8,0xa3d18),
             (0xa58ac,0xa58b8),(0xa58dc,0xa58f0),(0xa55cc,0xa55d8),
             (0xa546c,0xa5480),(0xa5414,0xa5420),(0xa5038,0xa5160),
             (0xa5398,0xa53b8),(0xa54a4,0xa54ac),(0xa581c,0xa5830),
             (0xa5910,0xa5924),(0x93544,0x93828))
    if args.active_accounting:windows+=((0x94630,0x94660),(0xa4a98,0xa4ba8),(0xa52d0,0xa52ec),(0xa57ec,0xa5810),(0xa54d4,0xa54e0),(0xa5634,0xa563c))
    decoded={ins.address:ins for lo,hi in windows for ins in Cs(CS_ARCH_ARM64,CS_MODE_ARM).disasm(read_va(raw,image['segments'],lo,hi-lo),lo)}
    regs=[getattr(A,'UC_ARM64_REG_X'+str(j))for j in range(29)]+[A.UC_ARM64_REG_X29,A.UC_ARM64_REG_X30]
    obj,table,output,device,stack,sp,ret=0x500000,0x501000,0x502000,0x60000000,0x800000,0x80ff00,0x900000
    mask=(1<<64)-1
    pool.write(directory/'experiment.json',dict(
        hypothesis=('cache IRQ entry/exit executes the existing timer/accounting C through active accumulation and strict counter/trace boundaries'if args.active_accounting else'96C14 commands4/5 execute actual invalidation, CPU/tuning policy and restoration; command8 is an indexed vtable query'),
        ABI='new serialized single-PE flat function component; caller owns initialized mapped object, empty tuning tables and explicit CPU/Device observations',
        hardware='finite independent read sequences and exact computed-write sinks; no native observation or write-to-read inference',
        old_guest_runs=0,main_Bus_imported=False,source_windows=[[hex(a),hex(b)]for a,b in windows]))
    def initial(shadow=(0x87654321,0xfedcba98,0,0xaabbccdd,0),platform=0,power=2,variant=16,flags=0,frequency=0):
        mem={obj+j:0 for j in range(0x100)};mem.update({table+j:0 for j in range(0x20)})
        mem.update({output+j:0xcc for j in range(8)});mem.update({stack+j:0xcc for j in range(0x10000)})
        def put(a,v,n=8):mem.update(enumerate(int(v).to_bytes(n,'little'),a))
        put(obj,0xcdc28);put(obj+8,device);put(obj+0x18,1,1)
        put(obj+0x20,table);put(obj+0x28,table);put(obj+0x30,power,4)
        for off,v in zip((0x34,0x38,0x3c,0x40,0x48),shadow,strict=True):put(obj+off,v,1 if off==0x48 else 4)
        put(0xda1f0,platform,4);put(0xda230,0,4);put(0xda234,0,4)
        put(0xecdb0,3,4);put(0xecdc8,0xbaadf1ac)
        for a,n in ((0xcdc28,0x70),(0xdaa0f,8),(0xda90e,5),(0xda905,5),(0xda8b4,8)):
            mem.update(enumerate(read_va(raw,image['segments'],a,n),a))
        if flags:put(0xda912,1,1);put(0xda909,1,1)
        if frequency:put(0xda8b8,frequency,4)
        return mem
    def observe(pc,value):return dict(pc=pc,value=value)
    def read_cpu(family=16):
        return [observe(0x95354,0x610f0140 if family==17 else 0x610f0000 if family==15 else 0x610f0300),observe(0x9535c,0x20000 if family==17 else 0 if family==15 else 0x10000)]
    def command5(variant=16,full=False,feature15=False):
        reads=[observe(0xa3cc8,0 if full else 4)];writes=[];mmio=[]
        if full:
            reads+=read_cpu(15 if feature15 else 17)
            if feature15:
                reads += [observe(0x952c4,0x11),observe(0x952d0,0x22),observe(0x952e0,0x33),observe(0x952ec,0x44),observe(0xa581c,0x123456789a),observe(0x95304,0),observe(0x95310,0x55)]
                writes += [observe(0x952cc,0x100011),observe(0x952dc,0x26),observe(0x952e8,0x8000000033),observe(0x952f4,0xa0044),observe(0xa5828,(0x123456789a&0xfffffff8ffffffff)|0x400000000),observe(0x95318,0x400000055),observe(0x95338,48000000)]
            else:
                reads += [observe(0x95248,0x1234),observe(0x95254,0x2345),observe(0xa581c,0x9876543210),observe(0x9526c,0x55550000),observe(0x95304,0x8000)]
                writes += [observe(0x95250,0x400000001234),observe(0x9525c,0x4000000002345),observe(0xa5828,(0x9876543210&0xfffffff8ffffffff)|0x400000000),observe(0x95274,0x55550400)]
            reads += [observe(0x97194,1<<35)]
            mmio += [('r',0x971a8,device+0x350000,8,0x101),('w',0x971bc,device+0x350000,8,0x8101)]
        writes += [observe(0x9709c,0xfedcba98),observe(0x96eb0,0x87654321)]
        reads += read_cpu(15 if feature15 else variant)
        off=0x51c18 if variant==17 else 0x51838
        before=0x100000;after=0x400000100000 if variant==17 else 0
        mmio += [('w',0x96ee8,device+0x320008,8,0xaabbccdd),('r',0x96f2c,device+off,8,before),('w',0x96f58,device+off,8,after)]
        return reads,writes,mmio
    cases=[]
    r,w,d=command5();cases.append(dict(name='invalidate-then-restore',memory=initial(),calls=[(4,1,0),(5,10,0)],
        reads=[observe(0xa3cc8,4),observe(0x97194,1<<35)]+r,
        sinks=[observe(0x96e60,0xffffffff),observe(0x96e64,0xffffffff)]+w,
        Device=[('r',0x971a8,device+0x350000,8,mask),('w',0x971bc,device+0x350000,8,mask&~0x8000)]+d))
    cases.append(dict(name='conditional-restore-both',memory=initial(shadow=(0xffffffff,0xffffffff,0,0,0),platform=16),calls=[(4,1,0)],reads=[],sinks=[observe(0x971f0,1),observe(0x97204,1)],Device=[]))
    special=initial(shadow=(0xffffffff,0x1234,0,0,0));special.update(enumerate((2).to_bytes(4,'little'),0xda234))
    cases.append(dict(name='argument8-gate-conditional',memory=special,calls=[(4,8,0)],reads=[observe(0xa3cc8,0),observe(0x97194,0)],sinks=[observe(0x971f0,1)],Device=[]))
    for feature15 in (False,True):
        family=15 if feature15 else 17;r,w,d=command5(family,True,feature15)
        cases.append(dict(name='full-refresh-feature'+str(family),memory=initial(shadow=(0x87654321,0xfedcba98,0,0xaabbccdd,0 if feature15 else 1),flags=1,frequency=48000000 if feature15 else 0),
            calls=[(5,1,0)],reads=r,sinks=w,Device=d))
    cases.append(dict(name='query-and-dispatch-returns',memory=initial(),calls=[(8,8,output),(2,0,0),(3,0,0),(6,0,0),(7,0,0),(0,0,0),(9,0,0)],reads=[],sinks=[],Device=[]))
    cases.append(dict(name='strict-second-invalidation',memory=initial(),calls=[(4,1,0)],reads=[observe(0xa3cc8,0)],sinks=[observe(0x96e60,0xffffffff)],Device=[]))
    r,w,d=command5();cases.append(dict(name='strict-independent-Device-read',memory=initial(),calls=[(5,10,0)],reads=r,sinks=w,Device=d[:1]))
    if args.active_accounting:
        account=0x503000
        def active_memory(trace=False):
            mem=initial(shadow=(0xffffffff,0xffffffff,0,0,0),platform=16)
            def put(a,v,n=8):mem.update(enumerate(int(v).to_bytes(n,'little'),a))
            mem.update({account+j:0xcc for j in range(0x40)})
            put(account+0x20,0);put(account+0x28,5);put(account+0x38,6)
            put(0x50ab18,account);put(0x50ab09,0,1);put(0xb0380,0x14 if trace else 4,1)
            mem.update(enumerate(read_va(raw,image['segments'],0xd9d08,0x60),0xd9d08))
            put(0xd9d08+0x38,5);put(0xd9d08+0x5c,0,1)
            if trace:
                put(0x50acb1,1,1);put(0x50acb6,0,1);put(0x50acb5,0,1);put(0x50acc0,90)
            return mem
        def active_case(name,reads,trace=False):
            return dict(name=name,memory=active_memory(trace),initial_daif=0,calls=[(4,1,0)],
                reads=[observe(0x94644,v)for v in reads],sinks=[observe(0x971f0,1),observe(0x97204,1)],Device=[])
        cases=[active_case('complete-entry-exit',[100,130]),active_case('counter-exhausted-after-entry',[100]),
               active_case('missing-total-after-update',[100,130]),active_case('trace-transport-strict',[100,110],True)]
        for address in range(account+0x28,account+0x30):cases[2]['memory'].pop(address)
    class Stop(Exception):
        def __init__(self,status,pc,address=0,width=0):self.status,self.pc,self.address,self.width=status,pc,address,width
    class Component:
        def __init__(self,case,memory=None):
            self.ram=dict(case['memory']if memory is None else memory);self.reads=copy.deepcopy(case['reads']);self.sinks=copy.deepcopy(case['sinks']);self.mmio=copy.deepcopy(case['Device'])
            self.rpos=self.spos=self.dpos=0;self.bank={'daif':case.get('initial_daif',0x80)};self.events=[];self.device_events=[];self.writes=[]
        def architecture(self,pc,word,value=0):
            ins=decoded[pc];assert int.from_bytes(ins.bytes,'little')==word
            name,operand=(part.strip()for part in ins.op_str.split(',',1))if ins.mnemonic in('mrs','msr')else('',ins.op_str)
            if ins.mnemonic=='mrs':
                name=operand
                if name=='daif':value=self.bank['daif']
                else:
                    if self.rpos>=len(self.reads):raise Stop(3,pc,word,8)
                    row=self.reads[self.rpos];assert row['pc']==pc,('different explicit architectural read',row,pc)
                    value=row['value'];self.rpos+=1
            elif ins.mnemonic=='msr':
                if name in('daifset','daifclr'):
                    value=int(operand[1:],0);self.bank['daif']=self.bank['daif']|(value<<6)if name=='daifset'else self.bank['daif']&~(value<<6)
                else:
                    if self.spos>=len(self.sinks):raise Stop(3,pc,word,8)
                    row=self.sinks[self.spos];assert(row['pc'],row['value'])==(pc,value),('different explicit MSR sink',row,pc,value)
                    self.spos+=1
                self.bank[name]=value
            else:value=0
            self.events.append(dict(pc=pc,word=word,mnemonic=ins.mnemonic,operands=ins.op_str,value=value));return value
        def byte(self,a):
            if a in self.ram:return self.ram[a]
            for seg in text_segments:
                if seg['name']=='__TEXT'and seg['vmaddr']<=a<seg['vmaddr']+seg['filesize']:
                    return raw[seg['fileoff']+a-seg['vmaddr']]
            raise KeyError(a)
        def Device(self,kind,pc,a,n,value=None):
            if self.dpos>=len(self.mmio):raise Stop(1 if kind=='r'else 2,pc,a,n)
            k,p,address,width,v=self.mmio[self.dpos];assert(k,p,address,width)==(kind,pc,a,n),('different Device operation',(k,p,address,width),(kind,pc,a,n))
            if kind=='w':assert v==value,('different Device write',v,value)
            self.dpos+=1;self.device_events.append([kind,pc,a,n,v]);return v
        def read(self,pc,a,n):
            if device<=a<device+0x600000:return self.Device('r',pc,a,n)
            try:return int.from_bytes(bytes(self.byte(a+j)for j in range(n)),'little')
            except KeyError:raise Stop(1,pc,a,n)
        def write(self,pc,a,n,value):
            value&=(1<<(n*8))-1
            if device<=a<device+0x600000:self.Device('w',pc,a,n,value)
            else:
                if not all(a+j in self.ram for j in range(n)):raise Stop(2,pc,a,n)
                self.ram.update(enumerate(value.to_bytes(n,'little'),a))
            if not stack<=a<stack+0x10000:self.writes.append(['w',pc,a,n,value.to_bytes(n,'little').hex()])
        def state(self):return dict(bank=self.bank,read_position=self.rpos,write_position=self.spos,Device_position=self.dpos,events=self.events,Device=self.device_events)
    all_targets=[]
    for case in cases:
        path=directory/(case['name']+'-target.json.gz')
        if path.exists():all_targets.append(load(path));continue
        comp=Component(case);uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM);uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
        uc.reg_write(A.UC_ARM64_REG_PSTATE,4|comp.bank['daif'])
        pages=set()
        for seg in text_segments:
            if seg['name']=='__TEXT':pages.update(range(seg['vmaddr']&~0xfff,(seg['vmaddr']+seg['filesize']+0xfff)&~0xfff,0x1000))
        pages.update(a&~0xfff for a in comp.ram);pages.update(range(device,device+0x600000,0x1000));pages.add(ret)
        for page in sorted(pages):uc.mem_map(page,0x1000)
        for seg in text_segments:
            if seg['name']=='__TEXT':uc.mem_write(seg['vmaddr'],raw[seg['fileoff']:seg['fileoff']+seg['filesize']])
        for block in pack(comp.ram):uc.mem_write(int(block['address'],16),bytes.fromhex(block['data']))
        failure=[];words=[];call_results=[]
        def halt(exc):failure.append(exc);uc.emu_stop()
        def code_hook(machine,pc,width,user):
            try:
                if pc==ret:machine.emu_stop();return
                if pc==0xa4b40:raise Stop(4,pc,0xa4880,0)
                if pc not in decoded:raise Stop(4,pc)
                ins=decoded[pc];words.append([hex(pc),ins.bytes.hex()])
                if ins.mnemonic in('mrs','msr','dsb','isb'):
                    word=int.from_bytes(ins.bytes,'little');value=0
                    if ins.mnemonic=='msr':
                        reg=ins.op_str.split(',')[-1].strip()
                        if reg.startswith('x'):value=machine.reg_read(regs[int(reg[1:])])
                    value=comp.architecture(pc,word,value)
                    if ins.mnemonic=='mrs':machine.reg_write(regs[int(ins.op_str.split(',')[0].strip()[1:])],value)
                    machine.reg_write(A.UC_ARM64_REG_PC,pc+4)
            except Stop as exc:halt(exc)
        def memory_read(machine,access,a,n,value,user):
            pc=machine.reg_read(A.UC_ARM64_REG_PC)
            try:machine.mem_write(a,comp.read(pc,a,n).to_bytes(n,'little'))
            except Stop as exc:halt(exc)
        def memory_write(machine,access,a,n,value,user):
            try:comp.write(machine.reg_read(A.UC_ARM64_REG_PC),a,n,value)
            except Stop as exc:halt(exc)
        uc.hook_add(UC_HOOK_CODE,code_hook);uc.hook_add(UC_HOOK_MEM_READ,memory_read);uc.hook_add(UC_HOOK_MEM_WRITE,memory_write)
        for command,argument,destination in case['calls']:
            for j,reg in enumerate(regs):uc.reg_write(reg,0x100000000+j)
            uc.reg_write(regs[0],obj);uc.reg_write(regs[1],command);uc.reg_write(regs[2],argument);uc.reg_write(regs[3],destination);uc.reg_write(regs[30],ret);uc.reg_write(A.UC_ARM64_REG_SP,sp)
            uc.emu_start(0x96c14,ret+4,count=10000)
            f=failure[-1]if failure else None
            call_results.append(dict(command=command,argument=argument,output=destination,value=uc.reg_read(regs[0]),stop=uc.reg_read(A.UC_ARM64_REG_PC),sp=uc.reg_read(A.UC_ARM64_REG_SP),status=0 if f is None else f.status,missing=0 if f is None else f.address,width=0 if f is None else f.width))
            if f:break
        target=dict(frame=dict(x=[hex(uc.reg_read(r))for r in regs],sp=hex(uc.reg_read(A.UC_ARM64_REG_SP)),pc=hex(uc.reg_read(A.UC_ARM64_REG_PC)),nzcv=hex(uc.reg_read(A.UC_ARM64_REG_NZCV))),name=case['name'],input={k:v for k,v in case.items()if k!='memory'},initial_RAM=pack(case['memory']),final_RAM=pack(comp.ram),writes=comp.writes,state=comp.state(),calls=call_results,words=words,native_observation=False)
        compressed(path,target);all_targets.append(target)
    # Every original target is already durable before the independent C runs.
    libpath=directory/'reference.so';cdir=Path(__file__).parent
    if not libpath.exists():
        built=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[str(cdir/n)for n in('mmu_runtime_cache_controller.c','mmu_runtime_device_mapper.c','mmu_runtime_callbacks.c','mmu_runtime_timer.c')]+['-o',str(libpath)],capture_output=True,text=True)
        (directory/'build.log').write_text(built.stdout+built.stderr);assert built.returncode==0,built.stderr
    lib=C.CDLL(str(libpath.resolve()));lib.runtime_cache_controller.argtypes=[C.POINTER(Bus),C.POINTER(U),U,U,Invoke,C.c_void_p,C.POINTER(Result)]
    reports=[]
    for case,target in zip(cases,all_targets,strict=True):
        observed_path=directory/(case['name']+'-C.json.gz')
        if observed_path.exists():observed=load(observed_path)
        else:
            comp=Component(case);errors=[];results=[]
            @Read
            def read(_,pc,a,n,out):
                try:out[0]=comp.read(pc,a,n);return 1
                except Stop:return 0
                except Exception as exc:errors.append(repr(exc));return 0
            @Write
            def write(_,pc,a,n,value):
                try:comp.write(pc,a,n,value);return 1
                except Stop:return 0
                except Exception as exc:errors.append(repr(exc));return 0
            @Action
            def action(_,kind,pc,operand,out):
                try:
                    ins=decoded[pc];word=int.from_bytes(ins.bytes,'little')
                    if kind==8:assert operand==word
                    out[0]=comp.architecture(pc,word,operand if kind==9 else 0);return 1
                except Stop:return 0
                except Exception as exc:errors.append(repr(exc));return 0
            @Invoke
            def invoke(_,call,out):out[0].status=4;out[0].stop=call[0].target;return 0
            bus=Bus(None,read,read,write,action)
            for command,argument,destination in case['calls']:
                bank=(U*31)(*(0x100000000+j for j in range(31)));bank[0]=obj;bank[1]=command;bank[2]=argument;bank[3]=destination;bank[30]=ret
                result=Result();status=lib.runtime_cache_controller(C.byref(bus),bank,0,comp.bank['daif'],invoke,None,C.byref(result));results.append(plain(result))
                if status:break
            observed=dict(results=results,state=comp.state(),final_RAM=pack(comp.ram),writes=comp.writes,errors=errors)
            compressed(observed_path,observed)
        assert not observed['errors'],(case['name'],observed['errors'])
        assert len(observed['results'])==len(target['calls'])
        for c,t in zip(observed['results'],target['calls'],strict=True):
            assert(c['status'],c['stop'],c['missing'],c['width'])==(t['status'],t['stop'],t['missing'],t['width']),(case['name'],c,t)
            if t['status']==4 and t['stop']==0xa4b40:assert c['pending']['arguments'][0]==t['value'],('trace event argument',c,t)
            if not t['status']:assert c['returned']==1 and c['value']==t['value']and t['sp']==sp,(case['name'],c,t)
        assert observed['writes']==target['writes'],(case['name'],'ordered writes',observed['writes'],target['writes'])
        actual=unpack(observed['final_RAM']);wanted=unpack(target['final_RAM'])
        assert {a:v for a,v in actual.items()if not stack<=a<stack+0x10000}=={a:v for a,v in wanted.items()if not stack<=a<stack+0x10000},(case['name'],'all nonstack RAM')
        cstate=copy.deepcopy(observed['state']);tstate=copy.deepcopy(target['state'])
        for state in(cstate,tstate):state['events']=[e for e in state['events']if not(e['mnemonic']=='mrs'and e['operands'].endswith(', daif'))]
        assert cstate==tstate,(case['name'],'complete architecture/Device state',cstate,tstate)
        reports.append(dict(name=case['name'],calls=len(target['calls']),original_words=len(target['words']),ordered_nonstack_writes=len(target['writes']),status=target['calls'][-1]['status'],stop=hex(target['calls'][-1]['stop']),RAM_and_architecture_and_Device_equal=True))
    report=dict(status='PASS_NEW_ACTIVE_CACHE_CONTROLLER_ACCOUNTING'if args.active_accounting else'PASS_NEW_FINITE_CACHE_CONTROLLER_COMMANDS',cases=reports,original_words=sum(r['original_words']for r in reports),calls=sum(r['calls']for r in reports),old_guest_runs=0,main_Bus_imported=False,target_saved_before_C=True)
    pool.write(directory/'checks.json',report);print(json.dumps(report,indent=2))

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--active-accounting',action='store_true',help='run only new active accounting entry/exit and strict dependency ABIs')
    parser.add_argument('--commands',action='store_true',help='run only new finite commands4/5/8 software function ABIs')
    parser.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    parser.add_argument('--targets',type=Path,default=Path('../../ane-mmu-runtime-peripherals'))
    parser.add_argument('--output',type=Path,default=Path('../../ane-mmu-runtime-cache-controller'))
    parser.add_argument('--stage',action='append',help='saved contiguous stages from96C14; no original guest execution')
    parser.add_argument('--entry',type=lambda value:int(value,0),default=0x96c14,choices=(0x96c14,0x96c64))
    parser.add_argument('--until-return',action='store_true',help='cut saved original accesses before first fetch of the actual initial LR; reconstruct scope RAM only from initial RAM and original prefix writes')
    parser.add_argument('--admit-new-services',action='store_true',help='admit only explicit later-stage architecture/port declarations while retaining initial runtime positions and RAM')
    parser.add_argument('--cached',action='store_true',help='consume the saved C output, no C or original re-execution')
    parser.add_argument('--admit-cold-file',action='store_true',help='add only the two explicit original-file declarations admitted by root')
    options=parser.parse_args()
    command_check(options)if options.commands or options.active_accounting else check(options)
