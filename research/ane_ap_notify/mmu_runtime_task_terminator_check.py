"""One cached current-reset TASKTERMINATOR C comparison, including escaped stack."""
from __future__ import annotations
import argparse,ctypes as C,subprocess
from pathlib import Path
from mmu_runtime_callbacks_check import load,save,fetch
from mmu_runtime_environment_check import ScalarMemory
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed,snapshot
from mmu_runtime_device_chain_check import plain
from mmu_runtime_peripherals import Architecture
from mmu_runtime_thread_svc_check import Frame,frame,number,beats


class Result(C.Structure):
    _fields_=[('frame',Frame)]+[(name,U)for name in 'receiver thread stop missing width reads writes actions'.split()]+[
        ('status',C.c_uint),('completed',C.c_uint)]


def check(args):
    args.output=args.output or args.targets/'C';args.output.mkdir(parents=True,exist_ok=True)
    cache=args.output/'C-target.json.gz'
    assert cache.exists()==args.cached_reference,'execute this new input once; then compare its saved C output'
    target=load(args.targets/'actual-TASKTERMINATOR.json.gz');source=load(args.targets/'source.json')
    assert(number(target['initial_frame']['pc']),number(target['frame']['pc']),target['error'],number(target['detail']))==(
        0x9c254,0x9b764,3,0xd4000001)
    initial=frame(target['initial_frame']);bank=target['initial_architecture']
    assert initial.x[1]==0x9dd6c
    compressed(args.output/'input.json.gz',dict(
        hypothesis='the current-reset9C254 Frame directly enters9DD6C, initializes its real once/TLS key, enqueues its real stack-backed wait record, unlinks itself and requests the pending SVC',
        target='actual-TASKTERMINATOR.json.gz',initial_frame=target['initial_frame'],initial_ram=target['initial_ram'],
        initial_architecture=bank,file_data_ranges=target['file_data_ranges'],initial_device_io=target['initial_device_io'],
        expected_frame=target['frame'],expected_error=target['error'],expected_detail=target['detail'],
        scope='full CPU/SIMD/stack/RAM, all ordered data accesses and architecture; no private-stack exclusion',
        escaped_wait_record='actual current+18 points into this same live stack; compare16 bytes explicitly as well',
        implementation='reuse worker.c IRQ/accounting, registry-lock, ready-remove and scheduler-request code; add actual9DD6C/once/TLS/wait',
        guest_instructions=0,Unicorn_runs=0,parent_replay=0,old_bootstrap_replay=0,new_RAM_inputs=0,new_register_inputs=0,
        successful_callee_services=0,callee_write_replay=0,wait_return_services=0))
    directory=Path(__file__).parent;library=args.output/'reference.so'
    if not args.cached_reference:
        built=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
            str(directory/'mmu_runtime_task_terminator.c'),'-o',str(library)],text=True,capture_output=True)
        (args.output/'build.log').write_text(built.stdout+built.stderr);assert not built.returncode,built.stderr
        lib=C.CDLL(str(library.resolve()))
        lib.runtime_task_terminator_reference.argtypes=[C.POINTER(Bus),C.POINTER(Frame),C.POINTER(Result)]
        lib.runtime_task_terminator_reference.restype=C.c_int
    memory=ScalarMemory(target,source,args.payload.read_bytes())
    arch=Architecture(source['words']);arch.restore(bank);arch.bus=memory;memory.arch=arch
    accesses=[];strict=[];errors=[]

    @Read
    def read(_,pc,address,width,out):
        try:
            data=memory.read(address,width);out[0]=int.from_bytes(data,'little')
            accesses.append(['r',pc,address,width,data.hex()]);return 1
        except KeyError as error:strict.append(['read',pc,address,width,str(error)]);return 0
        except Exception as error:errors.append(repr(error));return 0

    @Write
    def write(_,pc,address,width,value):
        try:
            data=value.to_bytes(width,'little');memory.write(address,data)
            accesses.append(['w',pc,address,width,data.hex()]);return 1
        except KeyError as error:strict.append(['write',pc,address,width,str(error)]);return 0
        except Exception as error:errors.append(repr(error));return 0

    @Action
    def action(_,kind,pc,operand,out):
        try:
            word=arch.sites[pc][0];assert kind in(1,2,8)
            if kind==8:assert operand==word
            else:assert operand==((word>>8)&15)
            out[0]=arch.operation(pc,word,0,0);return 1
        except KeyError as error:strict.append(['action',kind,pc,operand,str(error)]);return 0
        except Exception as error:errors.append(repr(error));return 0

    bus=Bus(None,read,read,write,action);result=Result()
    if args.cached_reference:
        observed=load(cache);status=observed['status'];blob=bytes.fromhex(observed['result_bytes'])
        assert len(blob)==C.sizeof(result);C.memmove(C.byref(result),blob,len(blob))
        accesses,strict,errors=[observed[key]for key in ('accesses','strict','errors')]
        arch.restore(observed['architecture'])
        memory.blocks=[(number(row['address']),bytearray.fromhex(row['data']))for row in observed['final_ram']]
    else:
        status=lib.runtime_task_terminator_reference(C.byref(bus),C.byref(initial),C.byref(result))
        compressed(cache,dict(status=status,result=plain(result),result_bytes=bytes(result).hex(),
            accesses=accesses,strict=strict,errors=errors,architecture=arch.state(),final_ram=snapshot(memory)))
    assert not errors and not strict,(errors,strict)
    assert(status,result.status,result.stop,result.missing,result.width,result.completed)==(3,3,0x9b764,0xd4000001,4,1),plain(result)
    actual,wanted=beats(accesses),beats([row for row in target['accesses']if row[0]in('r','w')and not fetch(row)])
    if actual!=wanted:
        i=next((i for i,(a,b)in enumerate(zip(actual,wanted))if a!=b),min(len(actual),len(wanted)))
        save(args.output/'first-access-difference.json',dict(index=i,actual=actual[max(0,i-4):i+10],
            expected=wanted[max(0,i-4):i+10],counts=[len(actual),len(wanted)]))
        raise AssertionError(('all ordered accesses including stack',i,len(actual),len(wanted)))
    expected_frame=frame(target['frame'])
    if bytes(result.frame)!=bytes(expected_frame):
        save(args.output/'frame-difference.json',dict(actual=plain(result.frame),expected=plain(expected_frame)))
        raise AssertionError('complete Frame')
    compared=0
    for(base,data),row in zip(memory.blocks,target['ram_overlay'],strict=True):
        assert base==number(row['address']);wanted_data=bytes.fromhex(row['data'])
        assert data==wanted_data,('complete RAM including all stack',hex(base))
        compared+=len(data)
    assert arch.state()==target['architecture'],'complete architecture/inputs/events/domain'
    assert target['initial_device_io']==target['device_io'],'Device unchanged'
    # The wait record escapes through thread+18, so check it separately even
    # though all its stack bytes already participated in the complete compare.
    wait=int.from_bytes(memory.read(result.thread+0x18,8),'little')
    assert result.frame.sp<=wait<initial.sp
    wait_bytes=memory.read(wait,16)
    assert wait_bytes==int(result.receiver+0x18).to_bytes(8,'little')+bytes(8)
    assert int.from_bytes(memory.read(result.receiver+0x18,8),'little')==result.thread
    assert memory.read(result.thread+0x2a,1)==b'\x03'
    key=int.from_bytes(memory.read(0x50ac32,2),'little');assert key<=3
    assert int.from_bytes(memory.read(result.thread+0x50+8*key,8),'little')==result.receiver
    checks=dict(status='PASS_SAME_RESET_TASKTERMINATOR_C',scope=['0x9c254','0x9b764'],
        receiver=hex(result.receiver),thread=hex(result.thread),TLS_key=key,
        escaped_wait_record=hex(wait),escaped_wait_record_bytes=wait_bytes.hex(),escaped_stack_explicitly_compared=True,
        complete_Frame_RAM_architecture_Device_equal=True,complete_RAM_bytes=compared,
        ordered_reads=sum(row[0]=='r'for row in accesses),ordered_writes=sum(row[0]=='w'for row in accesses),
        architecture_actions=result.actions,original_instruction_fetches=sum(fetch(row)for row in target['accesses']),
        original_retired_instructions=sum(fetch(row)for row in target['accesses'])-1,
        stop=hex(result.stop),missing=hex(result.missing),
        guest_instructions=0,Unicorn_runs=0,parent_replay=0,old_bootstrap_replay=0,new_RAM_inputs=0,new_register_inputs=0,
        successful_callee_services=0,callee_write_replay=0,wait_return_services=0)
    save(args.output/'checks.json',checks);print(checks);return checks


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--targets',type=Path,default=Path('../../ane-mmu-runtime-task-terminator'))
    parser.add_argument('--output',type=Path)
    parser.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    parser.add_argument('--cached-reference',action='store_true')
    check(parser.parse_args())
