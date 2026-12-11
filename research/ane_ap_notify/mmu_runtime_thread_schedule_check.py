"""Independent C of the one saved current-reset92C70 scheduler scope."""
from __future__ import annotations
import argparse,ctypes as C,json,subprocess
from pathlib import Path
from mmu_runtime_callbacks_check import Memory,load,save,fetch
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed,snapshot
from mmu_runtime_device_chain_check import plain
from mmu_runtime_thread_svc import Architecture

class Frame(C.Structure):
    _fields_=[('x',U*31),('sp',U),('pc',U),('nzcv',U),('q',C.c_ubyte*512)]
class Result(C.Structure):
    _fields_=[('frame',Frame)]+[(n,U)for n in
        'stop missing width reads writes actions daif previous_thread selected_thread selected_context selector_changed counter_reads'.split()]+[
        ('status',C.c_uint),('completed',C.c_uint)]

def frame(value):
    out=Frame();out.x[:]=[int(v,16)for v in value['x']]
    for key in('sp','pc','nzcv'):setattr(out,key,int(value[key],16))
    out.q[:]=bytes.fromhex(value['q']);return out

def normalized(rows):
    out=[]
    for kind,pc,address,width,data in rows:
        value=bytes.fromhex(data)
        for j in range(0,width,8):
            part=value[j:j+8];out.append([kind,pc,address+j,len(part),part.hex()])
    return out

def intervals(base,size,stacks):
    pieces=[(base,base+size)]
    for lo,hi,_ in stacks:
        pieces=[(a,min(b,lo))for a,b in pieces if a<min(b,lo)]+[(max(a,hi),b)for a,b in pieces if max(a,hi)<b]
    return sorted(pieces)

def check(args):
    args.output.mkdir(parents=True,exist_ok=True)
    source=load(args.targets/'source.json');name='actual-SVC-schedule'
    target=load(args.targets/(name+'.json.gz'));initial=target['initial_frame'];bank=target['initial_architecture']
    assert(initial['pc'],target['frame']['pc'],target['error'])==('0x92c70','0x92d60',0)
    assert initial['x'][19:21]==['0x15','0x0']
    raw=args.payload.read_bytes();memory=Memory(target,source,raw)
    arch=Architecture(source['words']);arch.restore(bank);memory.arch=arch;arch.bus=memory
    expected=[r for r in target['accesses']if not fetch(r)and not memory.stack(r[2])]
    counters=bank['inputs']['counter_observations'];position=counters['position']
    experiment=dict(hypothesis='the actual92C70 SVC tail selects its current ready inventory, runs real event accounting and restores the selected own-Bus context to ERET',
        stage=name,scope=dict(entry='0x92c70',stop_before='0x92d60 ERET'),initial_frame=initial,
        initial_architecture_values=bank['values'],counter_input=counters,
        RAM_input='only actual-SVC-schedule.initial_ram and its existing own file backing',
        ABIs=['serialized single PE function ABI; private C call-stack stores excluded',
            'same current mapper_bus callbacks; strict original-PC memory and architecture input',
            'existing timer/phase algorithms and bootstrap_scheduler context decoder reused as code only'],
        missing='conditional9C49C, active event/trace transport and other exception/return modes remain precise strict branches',
        guest_instructions=0,Unicorn_runs=0,parent_guest_replay=0,old_C_replay=0,allocation_return_services=0,
        callee_write_replay=0,foreign_context_CPU_RAM_imported=False,ERET_executed=False)
    save(args.output/'experiment.json',experiment)
    compressed(args.output/'input-target.json.gz',dict(**experiment,initial_architecture=bank,initial_ram=target['initial_ram'],
        file_data_ranges=target['file_data_ranges'],original_nonstack_accesses=expected,original_final_frame=target['frame']))
    library=args.output/'schedule-reference.so'
    if not args.cached_reference:
        command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(Path(__file__).with_name('mmu_runtime_thread_schedule.c')),'-o',str(library)]
        built=subprocess.run(command,text=True,capture_output=True);(args.output/'build.log').write_text(built.stdout+built.stderr)
        assert not built.returncode,built.stderr
    lib=C.CDLL(str(library.resolve()));lib.runtime_thread_schedule_reference.argtypes=[C.POINTER(Bus),C.POINTER(Frame),U,C.POINTER(Result)]
    accesses=[];actions=[];failures=[]
    @Read
    def read(_,pc,address,width,out):
        try:
            assert width<=8;data=memory.read(address,width);out[0]=int.from_bytes(data,'little')
            if not memory.stack(address):accesses.append(['r',pc,address,width,data.hex()])
            return 1
        except Exception as exc:failures.append(['read',hex(pc),hex(address),width,repr(exc)]);return 0
    @Write
    def write(_,pc,address,width,value):
        try:
            data=int(value).to_bytes(width,'little');memory.write(address,data)
            if not memory.stack(address):accesses.append(['w',pc,address,width,data.hex()])
            return 1
        except Exception as exc:failures.append(['write',hex(pc),hex(address),width,repr(exc)]);return 0
    @Read
    def physical(_,pc,address,width,out):
        failures.append(['unexpected physical service',hex(pc),hex(address),width]);return 0
    @Action
    def action(_,kind,pc,operand,out):
        try:
            word=arch.sites[pc][0]
            if kind==8:assert operand==word
            elif kind not in(1,2,9):raise KeyError(('unsupported schedule architecture operation',kind,hex(pc)))
            value=arch.operation(pc,word,operand if kind==9 else 0,0)
            actions.append(dict(kind=kind,pc=hex(pc),operand=hex(operand),result=hex(value)));out[0]=value;return 1
        except Exception as exc:failures.append(['architecture',hex(pc),repr(exc)]);return 0
    bus=Bus(None,read,physical,write,action);entry=frame(initial);result=Result()
    if args.cached_reference:
        observed=load(args.output/'C-target.json.gz');status=observed['status']
        blob=bytes.fromhex(observed['result_bytes']);assert len(blob)==C.sizeof(result);C.memmove(C.byref(result),blob,len(blob))
        accesses,actions,failures=observed['accesses'],observed['actions'],observed['failures'];arch.restore(observed['architecture'])
        memory.blocks=[(int(r['address'],16),bytearray.fromhex(r['data']))for r in observed['final_ram']]
    else:
        status=lib.runtime_thread_schedule_reference(C.byref(bus),C.byref(entry),bank['values']['daif'],C.byref(result))
        compressed(args.output/'C-target.json.gz',dict(status=status,C=plain(result),result_bytes=bytes(result).hex(),
            failures=failures,accesses=accesses,actions=actions,architecture=arch.state(),final_ram=snapshot(memory)))
    assert not failures,failures
    assert(status,result.status,result.completed,result.stop)==(0,0,1,0x92d60),plain(result)
    canonical=normalized(expected)
    assert accesses==canonical,('complete ordered nonstack reads/writes',len(accesses),len(canonical),
        next(((i,a,b)for i,(a,b)in enumerate(zip(accesses,canonical))if a!=b),None))
    assert bytes(result.frame)==bytes(frame(target['frame'])),'complete restored31GPR/32Q/SP/PC/NZCV'
    compared=0
    for (base,data),row in zip(memory.blocks,target['ram_overlay'],strict=True):
        assert base==int(row['address'],16);wanted=bytes.fromhex(row['data']);assert len(data)==len(wanted)
        for lo,hi in intervals(base,len(data),memory.stacks):
            assert data[lo-base:hi-base]==wanted[lo-base:hi-base],('complete nonstack RAM',hex(lo),hex(hi));compared+=hi-lo
    assert arch.state()==target['architecture'],'complete architecture bank/inputs/events/domain'
    assert arch.inputs['counter_observations']['position']==position+2
    assert result.counter_reads==2 and result.selected_context==arch.values['tpidrro_el0']
    assert result.daif==arch.values['daif']==0x2c0
    assert target['initial_device_io']==target['device_io'],'Device state changed in scheduler scope'
    report=dict(status='PASS_SAME_RESET_SELECTOR_CONTEXT_RESTORE_C',stage=name,scope=experiment['scope'],
        selected=dict(previous_thread=hex(result.previous_thread),thread=hex(result.selected_thread),context=hex(result.selected_context),changed=result.selector_changed),
        ordered_nonstack_read_beats=sum(r[0]=='r'for r in accesses),ordered_nonstack_writes=sum(r[0]=='w'for r in accesses),
        complete_nonstack_RAM_bytes=compared,architecture_actions=len(actions),complete_architecture_equal=True,
        complete_31GPR_32SIMD_SP_PC_NZCV_equal=True,Device_unchanged=True,counter_position=[position,position+2],
        unconsumed_counter_observations=len(counters['observations'])-position-2,
        guest_instructions=0,Unicorn_runs=0,parent_guest_replay=0,old_C_replay=0,allocation_return_services=0,
        callee_write_replay=0,ERET_executed=False,target_saved_before_compare=True)
    save(args.output/'checks.json',report);print(json.dumps(report,indent=2))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--targets',type=Path,default=Path('../../ane-mmu-runtime-thread-svc'))
    p.add_argument('--output',type=Path,default=Path('../../ane-mmu-runtime-thread-schedule'))
    p.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    p.add_argument('--cached-reference',action='store_true');check(p.parse_args())
