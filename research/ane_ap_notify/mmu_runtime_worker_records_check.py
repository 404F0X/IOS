"""Compare real9EC3C records against newly saved uninterrupted function targets."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
from mmu_runtime_callbacks_check import Memory,load,save,fetch
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed,snapshot
from mmu_runtime_peripherals import Architecture
from mmu_runtime_device_chain_check import plain
from mmu_runtime_thread_svc_check import number,beats
from mmu_runtime_service_table_check import Call,Invoke

class Result(C.Structure):
    _fields_=[('pending',Call)]+[(name,U)for name in 'value stop missing width daif reads writes actions records sends channel_failures logs allocations node'.split()]+[
        ('status',C.c_uint),('returned',C.c_uint)]

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--targets',type=Path,default=Path('../../ane-mmu-runtime-worker'))
    p.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    p.add_argument('--output',type=Path,default=Path('../../ane-mmu-runtime-worker-records'))
    args=p.parse_args();args.output.mkdir(parents=True,exist_ok=True)
    first=load(args.targets/'actual-worker-code-9ec3c.json.gz')
    last=load(args.targets/'actual-worker-code-a229c.json.gz');source=load(args.targets/'source.json')
    assert first['frame']==last['initial_frame']and first['ram_overlay']==last['initial_ram']
    target=copy.deepcopy(last)
    for name in ('initial_frame','initial_ram','initial_architecture','initial_device_io'):target[name]=first[name]
    target['accesses']=first['accesses']+last['accesses']
    memory=Memory(target,source,args.payload.read_bytes())
    memory.arch=Architecture(source['words']);memory.arch.restore(target['initial_architecture']);memory.arch.bus=memory
    current=int.from_bytes(memory.read(0xd9e28,8),'little')
    stack_base=int.from_bytes(memory.read(current+0x38,8),'little')
    stack_size=int.from_bytes(memory.read(current+0x40,8),'little')
    assert stack_size and stack_base<=number(first['initial_frame']['sp'])<=stack_base+stack_size
    stack_pages=[]
    for offset in range(0,stack_size,0x1000):
        size=min(0x1000,stack_size-offset);physical=memory.pa(stack_base+offset,'r')
        assert memory.pa(stack_base+offset+size-1,'r')==physical+size-1
        stack_pages.append((physical,physical+size))
    def stack(address):return stack_base<=address<stack_base+stack_size
    def stack_physical(address):return any(a<=address<b for a,b in stack_pages)
    save(args.output/'experiment.json',dict(
        hypothesis='actual record vector notification enumerates records, executes recursive/ordinary mutexes and empty-channel sender/logger paths, then allocates and appends its callback through the current real heap',
        first_target='actual-worker-code-9ec3c',last_target='actual-worker-code-a229c',
        input='first.initial Frame arguments/RAM/architecture only; final states and accesses comparison-only',
        scope='9EC3C function ABI; private worker-stack scratch excluded',
        stack_owner_thread=hex(current),stack_base=hex(stack_base),stack_size=stack_size,
        guest_instructions=0,Unicorn_runs=0,old_ABIs_rerun=0,new_RAM_inputs=0,new_register_inputs=0))
    library=args.output/'reference.so';built=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror',
        '-shared','-fPIC',str(Path(__file__).with_name('mmu_runtime_worker_records.c')),'-o',str(library)],capture_output=True,text=True)
    (args.output/'build.log').write_text(built.stdout+built.stderr);assert not built.returncode,built.stderr
    lib=C.CDLL(str(library.resolve()))
    lib.runtime_worker_records_reference.argtypes=[C.POINTER(Bus),U,U,U,U,U,U,Invoke,C.c_void_p,C.POINTER(Result)]
    accesses=[];strict=[];errors=[]
    @Read
    def read(_,pc,address,width,out):
        try:
            assert not stack(address),'private stack read'
            data=memory.read(address,width);out[0]=int.from_bytes(data,'little');accesses.append(['r',pc,address,width,data.hex()]);return 1
        except KeyError as e:strict.append(['read',pc,address,width,str(e)]);return 0
        except Exception as e:errors.append(repr(e));return 0
    @Write
    def write(_,pc,address,width,value):
        try:
            assert not stack(address),'private stack write'
            data=value.to_bytes(width,'little');memory.write(address,data);accesses.append(['w',pc,address,width,data.hex()]);return 1
        except KeyError as e:strict.append(['write',pc,address,width,str(e)]);return 0
        except Exception as e:errors.append(repr(e));return 0
    @Action
    def action(_,kind,pc,operand,out):errors.append(['unexpected architecture',kind,pc,operand]);return 0
    @Invoke
    def invoke(_,call,result):errors.append(['unexpected external return service',plain(call.contents)]);return 0
    bus=Bus(None,read,read,write,action);result=Result();f=target['initial_frame'];x=[number(v)for v in f['x']]
    status=lib.runtime_worker_records_reference(C.byref(bus),x[0],x[1],x[2],x[3],x[30],
        target['initial_architecture']['values']['daif'],invoke,None,C.byref(result))
    compressed(args.output/'C-observed.json.gz',dict(status=status,result=plain(result),accesses=accesses,
        strict=strict,errors=errors,final_ram=snapshot(memory),architecture=memory.arch.state()))
    assert not errors,errors
    assert status==result.status==0 and result.returned==1 and not strict
    assert result.stop==number(target['frame']['pc'])==x[30]and result.value==number(target['frame']['x'][0])
    wanted=[r for r in target['accesses']if not fetch(r)and r[0]in('r','w')and not stack(r[2])]
    a,b=beats(accesses),beats(wanted)
    if a!=b:
        i=next((i for i,(l,r)in enumerate(zip(a,b))if l!=r),min(len(a),len(b)))
        raise AssertionError(('ordered nonstack access',i,a[max(0,i-3):i+6],b[max(0,i-3):i+6],len(a),len(b)))
    compared=0
    for (address,data),row in zip(memory.blocks,target['ram_overlay'],strict=True):
        assert address==number(row['address']);wanted_data=bytes.fromhex(row['data']);assert len(data)==len(wanted_data)
        for offset,(actual,expected)in enumerate(zip(data,wanted_data)):
            if stack_physical(address+offset):continue
            assert actual==expected,('full nonstack RAM',hex(address+offset),actual,expected)
            compared+=1
    assert memory.arch.state()==target['architecture'],'complete architecture'
    assert target['initial_device_io']==target['device_io'],'Device preserved'
    report=dict(status='PASS_SAME_RESET_WORKER_RECORD_NOTIFICATION',entry=hex(number(f['pc'])),
        return_pc=hex(result.stop),value=hex(result.value),records=result.records,sends=result.sends,
        real_empty_channel_failures=result.channel_failures,logs=result.logs,allocations=result.allocations,
        actual_new_node=hex(result.node),ordered_reads=result.reads,ordered_writes=result.writes,
        complete_nonstack_RAM_bytes=compared,architecture_Device_unchanged=True,
        original_executed_instructions=sum(fetch(r)for r in target['accesses'])-sum(bool(t['error'])for t in (first,last)),
        guest_instructions=0,Unicorn_runs=0,old_ABIs_rerun=0,new_RAM_inputs=0,new_register_inputs=0)
    save(args.output/'checks.json',report);print(report)

if __name__=='__main__':main()
