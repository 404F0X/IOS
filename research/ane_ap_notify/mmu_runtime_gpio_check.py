"""One new same-Bus7C34 ->7CA4 GPIO caller/constructor C comparison."""
from __future__ import annotations
import argparse,ctypes as C,subprocess
from pathlib import Path
from mmu_runtime_callbacks_check import Memory,load,save,fetch
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed,snapshot
from mmu_runtime_device_chain_check import plain
from mmu_runtime_peripherals import Architecture
from mmu_runtime_thread_svc_check import number,beats
from mmu_runtime_thread_schedule_check import intervals

class Result(C.Structure):
    _fields_=[(name,U)for name in 'value config stop missing width daif reads writes allocations'.split()]+[
        ('status',C.c_uint),('returned',C.c_uint)]

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--targets',type=Path,default=Path('../../ane-mmu-runtime-gpio'))
    p.add_argument('--output',type=Path)
    p.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    p.add_argument('--cached-reference',action='store_true',help='compare already saved C output without executing C again')
    args=p.parse_args()
    if args.output is None:args.output=args.targets/'C'
    args.output.mkdir(parents=True,exist_ok=True)
    cache=args.output/'C-target.json.gz'
    assert cache.exists()==args.cached_reference,'use --cached-reference for the saved new C output; execute each input once'
    target=load(args.targets/'actual-config-GPIO.json.gz');source=load(args.targets/'source.json')
    assert(target['initial_frame']['pc'],target['frame']['pc'],target['error'])==('0x7c34','0x7ca4',0)
    config=number(target['initial_frame']['x'][19]);bank=target['initial_architecture']
    save(args.output/'experiment.json',dict(
        hypothesis='the actual configuration continuation initializes its fields/literals, allocates a GPIO object through current heaps and executes its real base/registry constructor before publishing config+140',
        target='actual-config-GPIO.json.gz',entry='0x7c34',stop='0x7ca4',config=hex(config),
        input='only this saved target.initial_frame/RAM/architecture and its current original file backing',
        scope='nonstack function ABI; whole caller plus actual shared object_registry C in a single execution',
        pointer_or_callee_return_services=0,callee_write_replay=0,
        guest_instructions=0,Unicorn_runs=0,old_C_replay=0,new_RAM_inputs=0,new_register_inputs=0))
    directory=Path(__file__).parent;library=args.output/'reference.so'
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
        str(directory/'mmu_runtime_gpio.c'),str(directory/'mmu_runtime_object_registry.c'),'-o',str(library)]
    if not args.cached_reference:
        built=subprocess.run(command,text=True,capture_output=True)
        (args.output/'build.log').write_text(built.stdout+built.stderr);assert not built.returncode,built.stderr
        lib=C.CDLL(str(library.resolve()));lib.runtime_gpio_initialize.argtypes=[C.POINTER(Bus),U,U,C.POINTER(Result)]
    memory=Memory(target,source,args.payload.read_bytes())
    arch=Architecture(source['words']);arch.restore(bank);arch.bus=memory;memory.arch=arch
    accesses=[];strict=[];errors=[]
    @Read
    def read(_,pc,address,width,out):
        try:
            assert not memory.stack(address),'function ABI private stack read'
            data=memory.read(address,width);out[0]=int.from_bytes(data,'little')
            accesses.append(['r',pc,address,width,data.hex()]);return 1
        except KeyError as e:strict.append(['read',pc,address,width,str(e)]);return 0
        except Exception as e:errors.append(repr(e));return 0
    @Write
    def write(_,pc,address,width,value):
        try:
            assert not memory.stack(address),'function ABI private stack write'
            data=value.to_bytes(width,'little');memory.write(address,data)
            accesses.append(['w',pc,address,width,data.hex()]);return 1
        except KeyError as e:strict.append(['write',pc,address,width,str(e)]);return 0
        except Exception as e:errors.append(repr(e));return 0
    @Action
    def action(_,kind,pc,operand,out):
        try:
            word=arch.sites[pc][0]
            if kind==8:assert operand==word
            assert kind in(1,2,3,8,9)
            out[0]=arch.operation(pc,word,operand if kind==9 else 0,0);return 1
        except KeyError as e:strict.append(['action',kind,pc,operand,str(e)]);return 0
        except Exception as e:errors.append(repr(e));return 0
    bus=Bus(None,read,read,write,action);result=Result()
    if args.cached_reference:
        observed=load(cache);status=observed['status'];blob=bytes.fromhex(observed['result_bytes'])
        assert len(blob)==C.sizeof(result);C.memmove(C.byref(result),blob,len(blob))
        accesses,strict,errors=observed['accesses'],observed['strict'],observed['errors'];arch.restore(observed['architecture'])
        memory.blocks=[(number(row['address']),bytearray.fromhex(row['data']))for row in observed['final_ram']]
    else:
        status=lib.runtime_gpio_initialize(C.byref(bus),config,bank['values']['daif'],C.byref(result))
        compressed(cache,dict(status=status,result=plain(result),result_bytes=bytes(result).hex(),accesses=accesses,
            strict=strict,errors=errors,architecture=arch.state(),final_ram=snapshot(memory)))
    assert not errors and not strict,(errors,strict)
    assert(status,result.status,result.returned,result.stop)==(0,0,1,0x7ca4),plain(result)
    assert result.config==config and result.value==number(target['frame']['x'][0])
    expected=[r for r in target['accesses']if not fetch(r)and not memory.stack(r[2])]
    actual,wanted=beats(accesses),beats(expected)
    if actual!=wanted:
        i=next((i for i,(a,b)in enumerate(zip(actual,wanted))if a!=b),min(len(actual),len(wanted)))
        raise AssertionError(('ordered full nonstack accesses',i,actual[max(0,i-3):i+6],wanted[max(0,i-3):i+6],len(actual),len(wanted)))
    compared=0
    for (base,data),row in zip(memory.blocks,target['ram_overlay'],strict=True):
        assert base==number(row['address']);wanted_data=bytes.fromhex(row['data']);assert len(data)==len(wanted_data)
        for lo,hi in intervals(base,len(data),memory.stacks):
            assert data[lo-base:hi-base]==wanted_data[lo-base:hi-base],('complete nonstack RAM',hex(lo),hex(hi));compared+=hi-lo
    assert arch.state()==target['architecture'],'complete architecture bank/events/inputs/domain'
    assert target['initial_device_io']==target['device_io'],'Device unchanged'
    assert result.daif==arch.values['daif']
    assert int.from_bytes(memory.read(config+0x140,8),'little')==result.value
    checks=dict(status='PASS_SAME_RESET_GPIO_PUBLICATION_C',scope=['0x7c34','0x7ca4'],config=hex(config),
        GPIO=hex(result.value),published_slot=hex(config+0x140),allocations=result.allocations,
        ordered_nonstack_reads=sum(r[0]=='r'for r in accesses),ordered_nonstack_writes=sum(r[0]=='w'for r in accesses),
        complete_nonstack_RAM_bytes=compared,complete_architecture_Device_equal=True,
        original_executed_instructions=sum(fetch(r)for r in target['accesses']),
        guest_instructions=0,Unicorn_runs=0,old_C_replay=0,new_RAM_inputs=0,new_register_inputs=0,
        pointer_or_callee_return_services=0,callee_write_replay=0)
    save(args.output/'checks.json',checks);print(checks)

if __name__=='__main__':main()
