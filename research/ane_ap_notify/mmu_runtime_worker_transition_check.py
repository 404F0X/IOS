"""Independent C state/vector algorithm against fixed, cached worker scopes."""
from __future__ import annotations
import argparse,ctypes as C,subprocess
from pathlib import Path
from mmu_runtime_callbacks_check import Memory,load,save,fetch
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed,snapshot
from mmu_runtime_device_chain_check import plain
from mmu_runtime_thread_svc_check import number,beats
from mmu_runtime_peripherals import Architecture

class Call(C.Structure):
    _fields_=[('pc',U),('target',U),('arguments',U*4),('defined_argument_mask',U),('return_pc',U)]
class Callee(C.Structure):
    _fields_=[(n,U)for n in 'value stop missing width'.split()]+[('status',C.c_uint),('returned',C.c_uint)]
Invoke=C.CFUNCTYPE(C.c_int,C.c_void_p,C.POINTER(Call),C.POINTER(Callee))
class Result(C.Structure):
    _fields_=[('pending',Call)]+[(n,U)for n in 'value stop missing width daif receiver old_state new_state callbacks reads writes actions calls'.split()]+[
        ('status',C.c_uint),('returned',C.c_uint)]

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--targets',type=Path,default=Path('../../ane-mmu-runtime-worker'))
    p.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    p.add_argument('--output',type=Path)
    p.add_argument('--last-stage',help='explicit new final scope; omitted means consume the already saved vector-prefix C result')
    p.add_argument('--cached-reference',action='store_true')
    args=p.parse_args()
    if args.output is None:args.output=Path('../../ane-mmu-runtime-worker-transition')/('state-tail'if args.last_stage else'vector-prefix')
    args.output.mkdir(parents=True,exist_ok=True)
    names=['actual-worker-code-a3fc4','actual-worker-code-a42c8','actual-worker-code-98530']
    source=load(args.targets/'source.json')
    if args.last_stage:
        stages=source['runtime_worker_stages'];names=stages[stages.index(names[0]):stages.index(args.last_stage)+1]
    else:args.cached_reference=True
    targets=[load(args.targets/(name+'.json.gz'))for name in names]
    initial,last=targets[0],targets[-1]
    rows=[row for target in targets for row in target['accesses']]
    memory=Memory(initial,source,args.payload.read_bytes())
    memory.arch=Architecture(source['words']);memory.arch.restore(initial['initial_architecture']);memory.arch.bus=memory
    # The stack bounds are produced by this same current worker's constructor,
    # not inferred from addresses written by the target after-state.
    thread=int.from_bytes(memory.read(0xd9e28,8),'little')
    stack=int.from_bytes(memory.read(thread+0x38,8),'little')
    size=int.from_bytes(memory.read(thread+0x40,8),'little')
    stack_pa=memory.pa(stack,'r');excluded=[(a,b)for a,b,_ in memory.stacks]+[(stack_pa,stack_pa+size)]
    def is_stack(address):return memory.stack(address)or stack<=address<stack+size
    x=[number(v)for v in initial['initial_frame']['x']];daif=number(initial['initial_architecture']['values']['daif'])
    save(args.output/'experiment.json',dict(
        hypothesis='A3FC4 uses the current priority/mutex/state fields and real A3F50 vector records to reach the second callback9EC3C',
        targets=names,entry='A3FC4',arguments=x[:4],return_pc=hex(x[30]),daif=daif,
        execution_profile='explicit serialized single-PE CAS',worker_stack=dict(thread=hex(thread),base=hex(stack),size=size,physical=hex(stack_pa)),
        input='first target.initial RAM/Frame/architecture only; later target states are comparison-only',
        guest_instructions=0,Unicorn_runs=0,new_RAM_inputs=0,new_register_inputs=0))
    compressed(args.output/'input-target.json.gz',dict(initial=initial,names=names,original_scope_accesses=rows,
        target_ram=last['ram_overlay'],target_architecture=last['architecture']))
    observed_path=args.output/'C-observed.json.gz'
    if not args.cached_reference:
        library=args.output/'reference.so';here=Path(__file__).parent
        built=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
            str(here/'mmu_runtime_worker_transition.c'),str(here/'mmu_runtime_worker_records.c'),
            str(here/'mmu_runtime_worker_boot_callback.c'),str(here/'mmu_runtime_timer.c'),'-o',str(library)],capture_output=True,text=True)
        (args.output/'build.log').write_text(built.stdout+built.stderr);assert not built.returncode,built.stderr
        lib=C.CDLL(str(library.resolve()));fn=lib.runtime_worker_transition_reference
        fn.argtypes=[C.POINTER(Bus),U,U,U,U,U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
        accesses=[];actions=[];calls=[];strict=[];errors=[]
        words={number(row[0]):int.from_bytes(bytes.fromhex(row[1]),'little')for row in source['words']}
        @Read
        def read(_,pc,address,width,out):
            try:
                data=memory.read(address,width);out[0]=int.from_bytes(data,'little')
                accesses.append(['r',pc,address,width,data.hex()]);return 1
            except KeyError as e:strict.append(['read',pc,address,width,str(e)]);return 0
            except Exception as e:errors.append(repr(e));return 0
        @Write
        def write(_,pc,address,width,value):
            try:
                data=value.to_bytes(width,'little');memory.write(address,data)
                accesses.append(['w',pc,address,width,data.hex()]);return 1
            except KeyError as e:strict.append(['write',pc,address,width,str(e)]);return 0
            except Exception as e:errors.append(repr(e));return 0
        @Action
        def action(_,kind,pc,operand,out):
            try:
                assert kind in (1,2,8)
                word=operand if kind==8 else words[pc]
                out[0]=memory.arch.operation(pc,word,0,0)
                actions.append(dict(kind=kind,pc=pc,operand=operand,value=out[0]));return 1
            except KeyError as e:strict.append(['action',kind,pc,operand,str(e)]);return 0
            except Exception as e:errors.append(repr(e));return 0
        @Invoke
        def invoke(_,call,out):
            calls.append(plain(call.contents));return 0
        bus=Bus(None,read,read,write,action);result=Result()
        status=fn(C.byref(bus),*x[:4],x[30],daif,1,invoke,None,C.byref(result))
        compressed(observed_path,dict(status=status,result=plain(result),accesses=accesses,actions=actions,calls=calls,
            strict=strict,errors=errors,architecture=memory.arch.state(),final_ram=snapshot(memory)))
    observed=load(observed_path);r=observed['result']
    assert not observed['errors'],observed['errors']
    if not args.last_stage:
        assert not observed['strict'],observed['strict']
        assert observed['status']==r['status']==4 and not r['returned']
        assert(r['stop'],r['missing'],r['width'])==(0x9ec3c,0x9ec3c,0)
        assert r['pending']==dict(pc=0xa3f78,target=0x9ec3c,arguments=[0xd9940,1,0x21,0],defined_argument_mask=15,return_pc=0xa4084)
    else:
        pc=number(last['frame']['pc']);error=number(last['error']);detail=number(last['detail'])
        assert r['stop']==pc,('original stop PC',r,last['frame'])
        if error==3:
            assert observed['status']==r['status']==3 and not r['returned']
            assert(r['missing'],r['width'])==(detail,4 if pc==0x9b764 else 8)
            if pc==0x9b764:assert not observed['strict']
            else:assert observed['strict']==[['action',8,pc,detail,observed['strict'][0][4]]]
        elif not error and pc==x[30]:assert observed['status']==r['status']==0 and r['returned']==1
        elif not error and pc==0x9b764:assert observed['status']==r['status']==4 and not r['returned']
        else:raise AssertionError(('new cached target is not a function return or supported strict boundary',pc,error,detail))
    wanted=[row for row in rows if row[0]in ('r','w')and not fetch(row)and not is_stack(row[2])]
    actual=[row for row in observed['accesses']if not is_stack(row[2])]
    assert beats(actual)==beats(wanted),('ordered nonstack accesses',beats(actual),beats(wanted))
    final={number(row['address']):bytes.fromhex(row['data'])for row in last['ram_overlay']}
    compared=0
    for row in observed['final_ram']:
        base=number(row['address']);data=bytes.fromhex(row['data']);wanted=final[base]
        cuts=[(base,base+len(data))]
        for low,high in excluded:
            cuts=[part for a,b in cuts for part in [(a,min(b,low)),(max(a,high),b)]if part[0]<part[1]]
        for a,b in cuts:
            assert data[a-base:b-base]==wanted[a-base:b-base],('complete scoped nonstack RAM',hex(a),hex(b));compared+=b-a
    assert observed['architecture']==last['architecture'],'architecture bank/inputs/events/domain'
    assert initial['initial_device_io']==last['device_io'],'Device port'
    report=dict(status='PASS_SAME_RESET_WORKER_STATE_TRANSITION_CHAIN'if args.last_stage else'PASS_SAME_RESET_WORKER_STATE_VECTOR_PREFIX',entry='0xa3fc4',stop=hex(r['stop']),
        original_scopes=names,callbacks=r['callbacks'],ordered_nonstack_reads=sum(row[0]=='r'for row in actual),
        ordered_nonstack_writes=sum(row[0]=='w'for row in actual),nonstack_RAM_bytes=compared,
        architecture_actions=len(observed['actions']),full_architecture_match=True,pending=r['pending'],strict=observed['strict'],
        guest_instructions=0,Unicorn_runs=0,old_ABIs_rerun=0,new_RAM_inputs=0,new_register_inputs=0)
    save(args.output/'checks.json',report);print(report)

if __name__=='__main__':main()
