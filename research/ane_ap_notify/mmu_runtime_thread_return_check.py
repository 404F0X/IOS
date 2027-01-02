"""One new cached System Thread return, strict C versus the original target."""
from __future__ import annotations
import argparse,ctypes as C,json,subprocess
from pathlib import Path
from mmu_runtime_callbacks_check import Memory,load,save,fetch
from mmu_runtime_device_mapper_check import U,Action,compressed,snapshot
from mmu_runtime_device_chain_check import plain
from mmu_runtime_thread_svc_check import Frame,frame
from mmu_runtime_peripherals import Architecture

Read=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,C.c_uint,C.POINTER(C.c_ubyte))
Write=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,C.c_uint,C.POINTER(C.c_ubyte))
class Result(C.Structure):
    _fields_=[('frame',Frame)]+[(n,U)for n in 'daif missing width reads writes actions'.split()]+[
        ('status',C.c_uint),('returned',C.c_uint)]


def as_frame(value):
    return dict(x=[hex(v)for v in value.x],sp=hex(value.sp),pc=hex(value.pc),
        nzcv=hex(value.nzcv),q=bytes(value.q).hex())


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--targets',type=Path,default=Path('../../ane-mmu-runtime-thread-return'))
    p.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    p.add_argument('--output',type=Path,default=Path('../../ane-mmu-runtime-thread-return/C'))
    args=p.parse_args();args.output.mkdir(parents=True,exist_ok=True)
    assert not(args.output/'checks.json').exists(),'consume the saved new C comparison'
    target=load(args.targets/'actual-System-Thread-return.json.gz')
    source=load(args.targets/'source.json')
    assert target['target_saved_before_check']
    save(args.output/'experiment.json',dict(
        hypothesis='the restored System Thread returns through its own real scheduler lock and saved request/factory/wrapper stacks, including existing active IRQ-accounting algorithms',
        input='only target.initial Frame, RAM, architecture and immutable own file backing',
        expected='same complete Frame/RAM/ordered reads and writes/architecture at7C34, without a new native input',
        guest=0,Unicorn=0,allocation_return_services=0,foreign_context_imported=False,
        unsupported='idle-thread callback and trace-producing phase remain strict actual PCs'))
    compressed(args.output/'input.json.gz',dict(initial_frame=target['initial_frame'],
        initial_ram=target['initial_ram'],initial_architecture=target['initial_architecture'],
        file_data_ranges=target['file_data_ranges']))
    library=args.output/'reference.so'
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
        str(Path(__file__).with_name('mmu_runtime_thread_return.c')),str(Path(__file__).with_name('mmu_runtime_timer.c')),
        '-o',str(library)]
    built=subprocess.run(command,capture_output=True,text=True)
    (args.output/'build.log').write_text(built.stdout+built.stderr)
    assert built.returncode==0,built.stderr
    memory=Memory(target,source,args.payload.read_bytes())
    memory.arch=Architecture(source['words']);memory.arch.restore(target['initial_architecture']);memory.arch.bus=memory
    accesses=[];actions=[];strict=[];errors=[]
    @Read
    def read(_,pc,address,width,out):
        try:
            data=memory.read(address,width);C.memmove(out,data,width)
            accesses.append(['r',pc,address,width,data.hex()]);return 1
        except KeyError as e:strict.append(['read',pc,address,width,str(e)]);return 0
        except Exception as e:errors.append(repr(e));return 0
    @Write
    def write(_,pc,address,width,value):
        try:
            data=C.string_at(value,width);memory.write(address,data)
            accesses.append(['w',pc,address,width,data.hex()]);return 1
        except KeyError as e:strict.append(['write',pc,address,width,str(e)]);return 0
        except Exception as e:errors.append(repr(e));return 0
    @Action
    def action(_,kind,pc,operand,out):
        before=json.dumps(memory.arch.state(),sort_keys=True)
        try:
            word=memory.arch.sites[pc][0]
            if kind==8:assert operand==word
            else:assert kind in(1,2)
            value=memory.arch.operation(pc,word,0,0);out[0]=value
            actions.append(dict(kind=kind,pc=hex(pc),operand=hex(operand),value=hex(value)));return 1
        except KeyError as e:
            assert json.dumps(memory.arch.state(),sort_keys=True)==before
            strict.append(['architecture',kind,pc,operand,str(e)]);return 0
        except Exception as e:errors.append(repr(e));return 0
    lib=C.CDLL(str(library.resolve()));reference=lib.runtime_thread_return_reference
    reference.argtypes=[C.POINTER(Frame),U,Read,Write,Action,C.c_void_p,C.POINTER(Result)]
    reference.restype=C.c_int
    initial=frame(target['initial_frame']);result=Result()
    status=reference(C.byref(initial),target['initial_architecture']['values']['daif'],read,write,action,None,C.byref(result))
    compressed(args.output/'C-observed.json.gz',dict(status=status,result=plain(result),
        frame=as_frame(result.frame),accesses=accesses,actions=actions,strict=strict,errors=errors,
        architecture=memory.arch.state(),final_ram=snapshot(memory)))
    assert not errors and not strict,(errors,strict)
    assert status==result.status==0 and result.returned==1
    assert as_frame(result.frame)==target['frame'],('complete Frame',as_frame(result.frame),target['frame'])
    wanted=[row for row in target['accesses']if not fetch(row)]
    if accesses!=wanted:
        i=next((i for i,(a,b)in enumerate(zip(accesses,wanted))if a!=b),min(len(accesses),len(wanted)))
        raise AssertionError(('ordered accesses',i,accesses[i:i+2],wanted[i:i+2]))
    assert snapshot(memory)==target['ram_overlay'],'complete RAM'
    assert memory.arch.state()==target['architecture'],'complete architecture'
    assert result.daif==target['architecture']['values']['daif']
    assert target['initial_device_io']==target['device_io']
    assert target['initial_architecture']['mmio_writes']==target['mmio_writes']
    report=dict(status='PASS_CACHED_SYSTEM_THREAD_RETURN_FULL_STATE',
        entry='0x9b768',return_pc=hex(result.frame.pc),returned_thread=hex(result.frame.x[0]),
        complete_Frame=True,complete_RAM_bytes=sum(len(row['data'])//2 for row in target['ram_overlay']),
        ordered_accesses=len(accesses),ordered_reads=result.reads,ordered_writes=result.writes,
        architecture_actions=len(actions),complete_architecture=True,Device_unchanged=True,
        shared_timer_and_accounting_C=True,guest=0,Unicorn=0,old_ABIs_replayed=0,
        source_target='actual-System-Thread-return.json.gz',new_inputs=0)
    save(args.output/'checks.json',report);print(json.dumps(report))


if __name__=='__main__':main()
