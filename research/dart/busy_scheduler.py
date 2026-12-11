"""Connect the retained DART poll return to its original scheduler and retry."""
from __future__ import annotations
import argparse
import ctypes as C
from pathlib import Path
import subprocess

from busy_wait import BusyMethods,read,save,ram,S,CTX

STACK=0x50000000


class Frame(C.Structure):
    _fields_=[('x',C.c_uint64*31)]+[(n,C.c_uint64)for n in ('sp','pc','nzcv')]


class Write(C.Structure):
    _fields_=[('address',C.c_uint64),('value',C.c_uint64),('size',C.c_uint32),('reserved',C.c_uint32)]


class Result(C.Structure):
    _fields_=[('count',C.c_uint32),('reserved',C.c_uint32),('writes',Write*24)]


def frame(value):
    return Frame((C.c_uint64*31)(*(int(v,16)for v in value['x'])),
                 *(int(value[k],16)for k in ('sp','pc','nzcv')))


def frame_json(value):
    return dict(x=[hex(v)for v in value.x],sp=hex(value.sp),pc=hex(value.pc),nzcv=hex(value.nzcv))


def restore_checkpoint(kernel,directory,stage='outer-retry-needs-fresh-counter'):
    """Host-only restoration of this branch, including finite CPU inputs."""
    saved=read(Path(directory)/(stage+'-target.json.gz'))
    return saved,BusyMethods.restore(kernel,saved['state'])


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    experiment=args.output/'experiment.json'
    if not experiment.exists():
        save(experiment,dict(parent=str(args.parent),
            hypothesis='poll return1 takes the real scheduler failure/lock-release path; the outer owner retries without synthesizing TLB completion',
            expected='actual scheduler returns0 at7ab34, original caller reacquires its scheduler lock and stops on the next exhausted counter input',
            old_guest_prefix_replayed=0,new_external_inputs=[],native_hardware_completion_known=False))
    initial=read(args.parent)['state']
    assert int(initial['frame']['pc'],16)==S+0x7acbc
    assert int(initial['frame']['x'][0],16)==1
    stages=[];state=initial
    for name,boundary in [('scheduler-failure-return',S+0x7ab34),
                          ('outer-retry-needs-fresh-counter',None)]:
        path=args.output/(name+'-target.json.gz')
        if path.exists():
            target=read(path)
            assert target['initial_state']==state
        else:
            machine=BusyMethods.restore(args.kernel,state)
            machine.stop_pcs=set()if boundary is None else {boundary}
            before=machine.snapshot()
            execution=machine.resume()
            target=dict(initial_state=state,execution_initial_state=before,
                        execution=execution,state=machine.snapshot())
            save(path,target)
        state=target['state'];stages.append((name,target))

    # Target executions above are durable before compiling/checking the model.
    library=args.output/'reference.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
                    '-o',str(library),str(Path(__file__).with_suffix('.c'))],check=True)
    lib=C.CDLL(str(library.resolve()))
    lib.dart_busy_scheduler_return.argtypes=[C.POINTER(Frame),C.c_void_p,C.c_void_p,C.POINTER(Result)]
    lib.dart_busy_scheduler_retry.argtypes=[C.POINTER(Frame),C.c_void_p,C.c_void_p,C.c_void_p,C.c_uint32,C.POINTER(Result)]
    checks=[]
    for index,(name,target) in enumerate(stages):
        before,after=target['execution_initial_state'],target['state']
        memory=ram(before);expected=dict(memory)
        def buffer(address,size):
            return (C.c_uint8*size).from_buffer_copy(bytes(memory[address+j]for j in range(size)))
        context=buffer(CTX,0xb00);stack=buffer(STACK,0x10000)
        model=frame(before['frame']);result=Result()
        if index==0:
            assert lib.dart_busy_scheduler_return(C.byref(model),context,stack,C.byref(result))==0
            assert target['execution']['status']=='component_boundary'
            assert after['calls']==[]
        else:
            declaration=buffer(S+0x58eb8,32)
            op=before['diagnostic_lock_service']['precommand_values']['0x7a000080']
            assert lib.dart_busy_scheduler_retry(C.byref(model),context,stack,declaration,int(op,16),C.byref(result))==0
            pending=target['execution']['pending']
            assert pending['kind']=='missing_arch_input' and pending['register']=='cntvctss_el0'
            assert after['calls']==[hex(S+0x7ab34),hex(S+0x7acbc)]
        assert frame_json(model)==after['frame'],(name,frame_json(model),after['frame'])
        for address,data in ((CTX,bytes(context)),(STACK,bytes(stack))):
            for j,value in enumerate(data):expected[address+j]=value
        assert expected==ram(after),'complete own RAM, including preserved regions'
        writes=[(w.address,w.size,w.value)for w in result.writes[:result.count]]
        observed=[(int(e['address'],16),e['size'],int(e['value'],16)&((1<<(8*e['size']))-1))
                  for e in target['execution']['events']if e['kind']=='write']
        assert writes==observed,(name,writes,observed)
        assert after['busy_wait_service']==before['busy_wait_service'],'no counter or wake sample added/consumed'
        assert after['arch']==before['arch']
        assert after['diagnostic_lock_service']['written_unknown']==before['diagnostic_lock_service']['written_unknown']
        assert not any(e['kind']=='write_op'for e in after['diagnostic_lock_service']['effects'][len(before['diagnostic_lock_service']['effects']):])
        source=BusyMethods.restore(args.kernel,after)
        for address,word,mnemonic,operands in target['execution']['words']:
            assert source.code[int(address,16)]==[word,mnemonic,operands]
        restored=source.snapshot()
        for key in ('frame','memory','calls','arch','busy_wait_service','diagnostic_lock_service','error_status_service','pending'):
            assert restored[key]==after[key],(name,key)
        retired=len(target['execution']['words'])-bool(target['execution']['pending'])
        checks.append(dict(name=name,status='PASS',new_retired_original_words=retired,
            full_GPR_SP_PC_NZCV=True,entire_RAM=True,ordered_stores=result.count,
            owner_preserved=hex(context[0xa47]),scheduler_lock=context[0xa4a],
            queued=int.from_bytes(bytes(context[0xa8c:0xa8e]),'little'),
            inflight=int.from_bytes(bytes(context[0xa8e:0xa90]),'little'),
            pc=after['frame']['pc'],pending=after['pending'],restore_guest_words=0))
    result=dict(status='PASS_SCHEDULER_RELEASE_AND_OUTER_RETRY',stages=checks,
        new_retired_original_words=sum(c['new_retired_original_words']for c in checks),
        old_guest_prefix_replayed=0,new_external_inputs=[],postwrite_completion_supplied=False,
        hardware_state_known=False,retained_parent_bytes=len(ram(initial)))
    save(args.output/'checkpoint.json.gz',dict(state=state,check=result))
    save(args.output/'checks.json',result)
    print(result)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('kernel','parent','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
