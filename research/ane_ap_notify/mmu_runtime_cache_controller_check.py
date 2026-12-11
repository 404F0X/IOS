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
    memory.arch.inputs=copy.deepcopy(first['initial_architecture']['inputs'])
    memory.arch.values=copy.deepcopy(first['initial_architecture']['values'])
    memory.arch.domain=domain=Domain.restore(first['initial_architecture']['translation_domain'])
    rows=[row for t in targets for row in t['accesses']]
    expected=[row for row in rows if row[0]=='w'and not memory.stack(row[2])]
    pool.write(args.output/'experiment.json',dict(
        hypothesis='actual96C14 command1 produces6MiB region length, executes the real mapper, publishes mapped base/flags, and strictly reads the unprovided power lifecycle word',
        stages=names,initial_frame=first['initial_frame'],native_stop=last['frame']['pc'],
        native_error=last['error'],native_detail=last['detail'],
        APIs='same-Bus mapper/heap/callback implementations; no saved-output callee replay',
        new_guest_instructions=0,Unicorn_runs=0,parent_guest_replay=0,new_RAM_inputs=0,cold_file_declarations=admissions))
    compressed(args.output/'input-target.json.gz',dict(initial_ram=first['initial_ram'],
        original_accesses=rows,native_frame=last['frame'],initial_architecture=first['initial_architecture']))
    library_path=args.output/'reference.so'
    if not library_path.exists():
        directory=Path(__file__).parent
        command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[
            str(directory/name)for name in ('mmu_runtime_cache_controller.c','mmu_runtime_device_mapper.c','mmu_runtime_callbacks.c')]+['-o',str(library_path)]
        built=subprocess.run(command,text=True,capture_output=True)
        (args.output/'build.log').write_text(built.stdout+built.stderr);assert built.returncode==0,built.stderr
    library=C.CDLL(str(library_path.resolve()))
    library.runtime_cache_controller.argtypes=[C.POINTER(Bus),C.POINTER(U),U,U,Invoke,C.c_void_p,C.POINTER(Result)]
    library.runtime_cache_controller_resume96c64.argtypes=[C.POINTER(Bus),U,U,U,U,Invoke,C.c_void_p,C.POINTER(Result)]
    writes=[];actions=[];strict=[];errors=[];calls=[]
    @Read
    def read(_,pc,address,width,value):
        try:value[0]=int.from_bytes(memory.read(address,width),'little');return 1
        except KeyError as exc:strict.append(dict(kind='read',pc=hex(pc),address=hex(address),width=width,reason=str(exc)));return 0
        except Exception as exc:errors.append(['read',str(exc)]);return 0
    @Read
    def physical(_,pc,address,width,value):
        try:value[0]=int.from_bytes(memory.physical(address,width),'little');return 1
        except Exception as exc:errors.append(['physical',str(exc)]);return 0
    @Write
    def write(_,pc,address,width,value):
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
            else:raise KeyError(('unsupported architecture action',kind))
            actions.append(dict(kind=kind,pc=hex(pc),operand=hex(operand),result=hex(value)));out[0]=value;return 1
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
        memory.arch.values=copy.deepcopy(observed['architecture_values']);domain=Domain.restore(observed['translation_domain'])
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
            final_RAM=snapshot(memory),architecture_values=memory.arch.values,translation_domain=domain.state())
    compressed(args.output/'C-observed.json.gz',observed)
    assert not errors,errors
    assert result.stop==int(last['frame']['pc'],16),(plain(result),last['frame']['pc'])
    if last['error']==1:assert(status,result.missing)==(1,int(last['detail'],16)),plain(result)
    if last['error']==3:assert(status,result.missing)==(3,int(last['detail'],16)),plain(result)
    wanted=split_writes(expected)
    assert len(writes)==len(wanted),('ordered nonstack store count',len(writes),len(wanted))
    for index,(actual,original)in enumerate(zip(writes,wanted,strict=True)):
        assert actual[2:]==original[2:],('ordered nonstack store',index,actual,original)
        generic=0x9a17c<=original[1]<0x9a4bc or 0x9baa8<=original[1]<0x9bb30 or 0x9b964<=original[1]<0x9b980
        assert actual[1]==original[1]or actual[1]==0 and generic,('original store PC',index,actual,original)
    final={int(row['address'],16):bytes.fromhex(row['data'])for row in last['ram_overlay']};compared=0
    for base,block in memory.blocks:
        if any(a<=base and base+len(block)<=b for a,b,_ in memory.stacks):continue
        assert bytes(block)==final[base],('complete nonstack RAM',hex(base));compared+=len(block)
    assert memory.arch.values==last['architecture']['values']
    assert domain.state()==last['architecture']['translation_domain']
    report=dict(status='PASS_CACHED_96C14_TUNING_CALLBACK_HEAP_TO_PRIVATE_MRS'if args.admit_cold_file else'PASS_CACHED_96C14_REAL_MAPPER_STRICT_POWER_WORD'if args.entry==0x96c14 else'PASS_CACHED_96C64_REAL_TUNING_PREFIX',stages=names,
        pending=dict(pc=hex(result.stop),address=hex(result.missing),width=result.width,C_status=status),
        mapped_VA=hex(result.mapper.value),mapped_pages=result.mapper.pages,mapped_length=hex(0x600000),
        canonical_ordered_nonstack_stores=len(writes),complete_nonstack_RAM_bytes=compared,
        complete_architecture_values_equal=True,complete_translation_domain_equal=True,architecture_actions=len(actions),
        allocations=result.allocations,virtual_calls=result.calls,target_saved_before_C=True,cold_file_declarations=admissions,
        new_guest_instructions=0,Unicorn_runs=0,parent_guest_replay=0,new_RAM_inputs=0)
    pool.write(args.output/'checks.json',report);print(json.dumps(report,indent=2))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    parser.add_argument('--targets',type=Path,default=Path('../../ane-mmu-runtime-peripherals'))
    parser.add_argument('--output',type=Path,default=Path('../../ane-mmu-runtime-cache-controller'))
    parser.add_argument('--stage',action='append',help='saved contiguous stages from96C14; no original guest execution')
    parser.add_argument('--entry',type=lambda value:int(value,0),default=0x96c14,choices=(0x96c14,0x96c64))
    parser.add_argument('--cached',action='store_true',help='consume the saved C output, no C or original re-execution')
    parser.add_argument('--admit-cold-file',action='store_true',help='add only the two explicit original-file declarations admitted by root')
    check(parser.parse_args())
