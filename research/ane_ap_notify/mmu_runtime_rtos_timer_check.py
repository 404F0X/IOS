"""One new saved same-Bus RTOSTimer/GPTimer0 caller and constructor C case."""
from __future__ import annotations
import argparse,ctypes as C,subprocess
from pathlib import Path
from mmu_runtime_callbacks_check import load,save,fetch
from mmu_runtime_environment_check import ScalarMemory,Call,Invoke
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed,snapshot
from mmu_runtime_device_chain_check import plain
from mmu_runtime_peripherals import Architecture
from mmu_runtime_thread_svc_check import number,beats
from mmu_runtime_thread_schedule_check import intervals

class Result(C.Structure):
    _fields_=[('pending',Call)]+[(n,U)for n in
        'value config rtos_timer gp_timer stop missing width daif reads writes actions allocations'.split()]+[
        ('status',C.c_uint),('returned',C.c_uint)]

def check(args):
    args.output=args.output or args.targets/'C';args.output.mkdir(parents=True,exist_ok=True)
    cache=args.output/'C-target.json.gz'
    assert cache.exists()==args.cached_reference,'execute this new input once, then compare the retained C result'
    source=load(args.targets/'source.json')
    names=args.target or source.get('runtime_rtos_timer_stages')
    assert names,'root must save the new stages before C; supply --target if metadata uses a different key'
    stages=[load(args.targets/(name if name.endswith('.json.gz')else name+'.json.gz'))for name in names]
    first,target=stages[0],stages[-1]
    assert number(first['initial_frame']['pc'])==0x7ce8
    assert target['error']!=8,'finish the original budget yield before comparing C'
    for before,after in zip(stages,stages[1:]):
        assert before['ram_overlay']==after['initial_ram'],'new stages must retain this same Bus'
        assert all(after['initial_architecture'][key]==value for key,value in before['architecture'].items())
        assert before['device_io']==after['initial_device_io']
    assert all(stage['file_data_ranges']==first['file_data_ranges']for stage in stages),'declare cold file bytes before this scope'
    rows=[row for stage in stages for row in stage['accesses']]
    config=number(first['initial_frame']['x'][19]);bank=first['initial_architecture']
    compressed(args.output/'input.json.gz',dict(
        hypothesis='the real7CE8 caller constructs and publishes RTOSTimer and configuration-selected GPTimer0 through this Bus actual heap, registry, hooks and IRQ accounting',
        target_stages=names,scope=['0x7ce8',target['frame']['pc']],initial_frame=first['initial_frame'],
        initial_ram=first['initial_ram'],initial_architecture=bank,file_data_ranges=first['file_data_ranges'],
        expected_frame=target['frame'],expected_error=target['error'],expected_detail=target['detail'],
        function_ABI='complete nonstack RAM/ordered accesses, X0/DAIF; caller-private scratch remains C local',
        execution_profile='serialized single PE on the actual current Bus',
        guest_instructions=0,Unicorn_runs=0,old_C_replay=0,new_RAM_inputs=0,new_register_inputs=0,
        allocation_return_services=0,callee_write_replay=0,foreign_RAM_imported=False))
    directory=Path(__file__).parent;library=args.output/'reference.so'
    if not args.cached_reference:
        command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[
            str(directory/(name+'.c'))for name in ('mmu_runtime_rtos_timer','mmu_runtime_object_registry')]+['-o',str(library)]
        built=subprocess.run(command,text=True,capture_output=True)
        (args.output/'build.log').write_text(built.stdout+built.stderr);assert not built.returncode,built.stderr
        lib=C.CDLL(str(library.resolve()))
        lib.runtime_rtos_timer_initialize.argtypes=[C.POINTER(Bus),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
        lib.runtime_rtos_timer_initialize.restype=C.c_int
    memory=ScalarMemory(first,source,args.payload.read_bytes())
    arch=Architecture(source['words']);arch.restore(bank);arch.bus=memory;memory.arch=arch
    accesses=[];strict=[];errors=[];invokes=[]
    @Read
    def read(_,pc,address,width,out):
        try:
            assert not memory.stack(address),'private stack is outside this function ABI'
            data=memory.read(address,width);out[0]=int.from_bytes(data,'little')
            accesses.append(['r',pc,address,width,data.hex()]);return 1
        except KeyError as error:strict.append(['read',pc,address,width,str(error)]);return 0
        except Exception as error:errors.append(repr(error));return 0
    @Write
    def write(_,pc,address,width,value):
        try:
            assert not memory.stack(address),'private stack is outside this function ABI'
            data=value.to_bytes(width,'little');memory.write(address,data)
            accesses.append(['w',pc,address,width,data.hex()]);return 1
        except KeyError as error:strict.append(['write',pc,address,width,str(error)]);return 0
        except Exception as error:errors.append(repr(error));return 0
    @Action
    def action(_,kind,pc,operand,out):
        try:
            word=arch.sites[pc][0];assert kind in(1,2,3,8,9)
            if kind==8:assert operand==word
            out[0]=arch.operation(pc,word,operand if kind==9 else 0,0);return 1
        except KeyError as error:strict.append(['action',kind,pc,operand,str(error)]);return 0
        except Exception as error:errors.append(repr(error));return 0
    @Invoke
    def invoke(_,call,out):
        invokes.append(plain(call.contents));out.contents.status=4
        out.contents.stop=call.contents.target;out.contents.daif=arch.values['daif'];return 0
    bus=Bus(None,read,read,write,action);result=Result()
    if args.cached_reference:
        observed=load(cache);status=observed['status'];blob=bytes.fromhex(observed['result_bytes'])
        assert len(blob)==C.sizeof(result);C.memmove(C.byref(result),blob,len(blob))
        accesses,strict,errors,invokes=[observed[key]for key in ('accesses','strict','errors','invokes')]
        arch.restore(observed['architecture'])
        memory.blocks=[(number(row['address']),bytearray.fromhex(row['data']))for row in observed['final_ram']]
    else:
        status=lib.runtime_rtos_timer_initialize(C.byref(bus),config,bank['values']['daif'],1,invoke,None,C.byref(result))
        compressed(cache,dict(status=status,result=plain(result),result_bytes=bytes(result).hex(),accesses=accesses,
            strict=strict,errors=errors,invokes=invokes,architecture=arch.state(),final_ram=snapshot(memory)))
    assert not errors,errors
    expected_stop=number(target['frame']['pc'])
    assert result.stop==expected_stop,(plain(result),target['frame'])
    if not target['error']:
        assert(status,result.status,result.returned,result.stop)==(0,0,1,0x7d5c),plain(result)
        assert not strict and not invokes,(strict,invokes)
        assert result.value==number(target['frame']['x'][0])
    else:
        assert status==result.status==target['error'],(plain(result),target['error'])
        assert not result.returned and result.missing==number(target['detail'])
    actual,wanted=beats(accesses),beats([row for row in rows if not fetch(row)and row[0]in('r','w')and not memory.stack(row[2])])
    if actual!=wanted:
        i=next((i for i,(a,b)in enumerate(zip(actual,wanted))if a!=b),min(len(actual),len(wanted)))
        save(args.output/'first-access-difference.json',dict(index=i,actual=actual[max(0,i-3):i+8],
            expected=wanted[max(0,i-3):i+8],counts=[len(actual),len(wanted)]))
        raise AssertionError(('complete ordered nonstack accesses',i,len(actual),len(wanted)))
    compared=0
    for(base,data),row in zip(memory.blocks,target['ram_overlay'],strict=True):
        assert base==number(row['address']);wanted_data=bytes.fromhex(row['data']);assert len(data)==len(wanted_data)
        for lo,hi in intervals(base,len(data),memory.stacks):
            assert data[lo-base:hi-base]==wanted_data[lo-base:hi-base],('complete nonstack RAM',hex(lo),hex(hi));compared+=hi-lo
    assert arch.state()==target['architecture'],'complete bank/events/inputs/domain'
    assert first['initial_device_io']==target['device_io'],'Device unchanged'
    assert result.daif==arch.values['daif']
    if result.returned:
        assert int.from_bytes(memory.read(0x5087b8,8),'little')==result.rtos_timer
        assert int.from_bytes(memory.read(result.rtos_timer,8),'little')==0xd42b0
        if result.gp_timer:
            slot=int.from_bytes(memory.read(config+0x120,8),'little')
            assert int.from_bytes(memory.read(slot,8),'little')==result.gp_timer
    checks=dict(status='PASS_SAME_RESET_RTOS_TIMER_C',scope=['0x7ce8',hex(expected_stop)],config=hex(config),
        RTOSTimer=hex(result.rtos_timer),GPTimer0=hex(result.gp_timer),allocations=result.allocations,
        GPTimer0_branch_executed=bool(result.gp_timer),RTOSTimer_global_slot='0x5087b8',
        GPTimer0_output_slot=hex(int.from_bytes(memory.read(config+0x120,8),'little'))if result.gp_timer else None,
        configuration_enable_value=hex(int.from_bytes(memory.read(config+0x128,8),'little')),
        counter_position=[bank['inputs']['counter_observations']['position'],arch.inputs['counter_observations']['position']],
        counter_remaining=len(arch.inputs['counter_observations']['observations'])-arch.inputs['counter_observations']['position'],
        ordered_nonstack_reads=sum(row[0]=='r'for row in accesses),ordered_nonstack_writes=sum(row[0]=='w'for row in accesses),
        complete_nonstack_RAM_bytes=compared,complete_architecture_Device_equal=True,
        architecture_actions=result.actions,original_executed_instructions=sum(fetch(row)for row in rows),returned=bool(result.returned),
        guest_instructions=0,Unicorn_runs=0,old_C_replay=0,new_RAM_inputs=0,new_register_inputs=0,
        allocation_return_services=0,callee_write_replay=0)
    save(args.output/'checks.json',checks);print(checks);return checks

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--targets',type=Path,default=Path('../../ane-mmu-runtime-rtos-timer'))
    parser.add_argument('--output',type=Path)
    parser.add_argument('--target',action='append',help='new target basename; repeat only for uninterrupted saved continuations')
    parser.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    parser.add_argument('--cached-reference',action='store_true')
    check(parser.parse_args())
