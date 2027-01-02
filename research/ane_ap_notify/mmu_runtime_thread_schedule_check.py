"""Independent C of the one saved current-reset92C70 scheduler scope."""
from __future__ import annotations
import argparse,copy,ctypes as C,json,subprocess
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
    names=[name]
    if getattr(args,'last_stage',None):
        stages=source['runtime_thread_svc_stages'];names=stages[stages.index(name):stages.index(args.last_stage)+1]
    targets=[load(args.targets/(n+'.json.gz'))for n in names]
    first,target=targets[0],targets[-1];initial=first['initial_frame'];bank=first['initial_architecture']
    assert initial['pc']=='0x92c70'
    completed=(target['frame']['pc'],target['error'])==('0x92d60',0)
    assert initial['x'][19:21]==['0x15','0x0']
    raw=args.payload.read_bytes();memory=Memory(first,source,raw)
    arch=Architecture(source['words']);arch.restore(bank);memory.arch=arch;arch.bus=memory
    admissions=[]
    for previous,part,part_name in zip(targets,targets[1:],names[1:]):
        old=previous['architecture'];new=part['initial_architecture']
        old_counter=old['inputs']['counter_observations'];new_counter=new['inputs']['counter_observations']
        if old_counter!=new_counter:
            assert(previous['frame']['pc'],previous['error'],previous['detail'])==('0x94644',3,'0xd53be028')
            assert part['initial_frame']['pc']=='0x94644'
            assert old_counter['position']==len(old_counter['observations'])==new_counter['position']
            assert new_counter['observations'][:len(old_counter['observations'])]==old_counter['observations']
            assert new_counter['transactions']==old_counter['transactions']
            assert new_counter['native_observation']is False
            # Native initial snapshots also carry fetch/walk/MMIO receipt
            # metadata. Only Architecture.state() keys form the CPU/domain
            # transition; no receipt data becomes an architectural input.
            old_without=copy.deepcopy(old);new_without={key:copy.deepcopy(new[key])for key in old}
            del old_without['inputs']['counter_observations'];del new_without['inputs']['counter_observations']
            assert old_without==new_without,('only the declared counter input may change between cached stages',part_name)
            admissions.append(dict(stage=part_name,pc=0x94644,word=0xd53be028,
                before_architecture=old,counter_input=new_counter,input_frame=part['initial_frame']))
    expected=[r for part in targets for r in part['accesses']if not fetch(r)and not memory.stack(r[2])]
    counters=bank['inputs']['counter_observations'];position=counters['position']
    experiment=dict(hypothesis='the actual92C70 SVC tail selects its current ready inventory, runs real event accounting and restores the selected own-Bus context to ERET',
        stage=name,stages=names,scope=dict(entry='0x92c70',stop_before=target['frame']['pc']),initial_frame=initial,
        initial_architecture_values=bank['values'],counter_input=counters,
        late_counter_admissions=admissions,
        RAM_input='only actual-SVC-schedule.initial_ram and its existing own file backing',
        ABIs=['serialized single PE function ABI; private C call-stack stores excluded',
            'same current mapper_bus callbacks; strict original-PC memory and architecture input',
            'existing timer/phase algorithms and bootstrap_scheduler context decoder reused as code only'],
        missing='unequal-clock9E098 fallback, active event/trace transport and other exception/return modes remain precise strict branches',
        guest_instructions=0,Unicorn_runs=0,parent_guest_replay=0,old_C_replay=0,allocation_return_services=0,
        callee_write_replay=0,foreign_context_CPU_RAM_imported=False,ERET_executed=False)
    save(args.output/'experiment.json',experiment)
    compressed(args.output/'input-target.json.gz',dict(**experiment,initial_architecture=bank,initial_ram=first['initial_ram'],
        file_data_ranges=first['file_data_ranges'],original_nonstack_accesses=expected,original_final_frame=target['frame']))
    library=args.output/'schedule-reference.so'
    if not args.cached_reference:
        command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(Path(__file__).with_name('mmu_runtime_thread_schedule.c')),'-o',str(library)]
        built=subprocess.run(command,text=True,capture_output=True);(args.output/'build.log').write_text(built.stdout+built.stderr)
        assert not built.returncode,built.stderr
    lib=C.CDLL(str(library.resolve()));lib.runtime_thread_schedule_reference.argtypes=[C.POINTER(Bus),C.POINTER(Frame),U,C.POINTER(Result)]
    accesses=[];actions=[];failures=[];admitted=[]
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
            elif kind not in(1,2,3,9):raise KeyError(('unsupported schedule architecture operation',kind,hex(pc)))
            if kind==8 and pc==0x94644 and len(admitted)<len(admissions):
                admission=admissions[len(admitted)];live=arch.inputs['counter_observations']
                before=admission['before_architecture']['inputs']['counter_observations']
                if live['position']==before['position']:
                    assert word==admission['word']and live==before
                    assert arch.state()==admission['before_architecture'],'same-Bus architecture at the actual strict admission point'
                    arch.inputs['counter_observations']=copy.deepcopy(admission['counter_input'])
                    admitted.append(dict(stage=admission['stage'],pc=hex(pc),position=live['position']))
            value=arch.operation(pc,word,operand if kind==9 else 0,0)
            actions.append(dict(kind=kind,pc=hex(pc),operand=hex(operand),result=hex(value)));out[0]=value;return 1
        except Exception as exc:failures.append(['architecture',hex(pc),repr(exc)]);return 0
    bus=Bus(None,read,physical,write,action);entry=frame(initial);result=Result()
    if args.cached_reference:
        observed=load(args.output/'C-target.json.gz');status=observed['status']
        blob=bytes.fromhex(observed['result_bytes']);assert len(blob)==C.sizeof(result);C.memmove(C.byref(result),blob,len(blob))
        accesses,actions,failures=observed['accesses'],observed['actions'],observed['failures'];arch.restore(observed['architecture'])
        admitted=observed.get('late_counter_admissions',[])
        memory.blocks=[(int(r['address'],16),bytearray.fromhex(r['data']))for r in observed['final_ram']]
    else:
        status=lib.runtime_thread_schedule_reference(C.byref(bus),C.byref(entry),bank['values']['daif'],C.byref(result))
        compressed(args.output/'C-target.json.gz',dict(status=status,C=plain(result),result_bytes=bytes(result).hex(),
            failures=failures,accesses=accesses,actions=actions,late_counter_admissions=admitted,architecture=arch.state(),final_ram=snapshot(memory)))
    if completed:
        assert not failures,failures
        assert(status,result.status,result.completed,result.stop)==(0,0,1,0x92d60),plain(result)
    else:
        assert(target['frame']['pc'],target['error'],target['detail'])==('0x94644',3,'0xd53be028')
        assert(status,result.status,result.completed,result.stop,result.missing,result.width)==(3,3,0,0x94644,0xd53be028,8),plain(result)
        assert len(failures)==1 and failures[0][:2]==['architecture','0x94644'],failures
    canonical=normalized(expected)
    assert accesses==canonical,('complete ordered nonstack reads/writes',len(accesses),len(canonical),
        next(((i,a,b)for i,(a,b)in enumerate(zip(accesses,canonical))if a!=b),None))
    if completed:assert bytes(result.frame)==bytes(frame(target['frame'])),'complete restored31GPR/32Q/SP/PC/NZCV'
    else:assert bytes(result.frame)==bytes(frame(initial)),'strict function-ABI stop retains its input Frame'
    compared=0
    for (base,data),row in zip(memory.blocks,target['ram_overlay'],strict=True):
        assert base==int(row['address'],16);wanted=bytes.fromhex(row['data']);assert len(data)==len(wanted)
        for lo,hi in intervals(base,len(data),memory.stacks):
            assert data[lo-base:hi-base]==wanted[lo-base:hi-base],('complete nonstack RAM',hex(lo),hex(hi));compared+=hi-lo
    assert arch.state()==target['architecture'],'complete architecture bank/inputs/events/domain'
    assert len(admitted)==len(admissions),'every late input is admitted at its own strict point'
    consumed=arch.inputs['counter_observations']['position']-position
    assert result.counter_reads==consumed
    if completed:assert result.selected_context==arch.values['tpidrro_el0']
    assert result.daif==arch.values['daif']==0x2c0
    assert target['initial_device_io']==target['device_io'],'Device state changed in scheduler scope'
    report=dict(status='PASS_SAME_RESET_SELECTOR_CONTEXT_RESTORE_C'if completed else'PASS_SAME_RESET_SELECTOR_DEADLINE_PREFIX_C',stage=name,stages=names,scope=experiment['scope'],
        selected=dict(previous_thread=hex(result.previous_thread),thread=hex(result.selected_thread),context=hex(result.selected_context),changed=result.selector_changed),
        ordered_nonstack_read_beats=sum(r[0]=='r'for r in accesses),ordered_nonstack_writes=sum(r[0]=='w'for r in accesses),
        complete_nonstack_RAM_bytes=compared,architecture_actions=len(actions),complete_architecture_equal=True,
        complete_31GPR_32SIMD_SP_PC_NZCV_equal=completed,strict_input_Frame_retained=not completed,
        Device_unchanged=True,counter_position=[position,position+consumed],
        unconsumed_counter_observations=len(arch.inputs['counter_observations']['observations'])-position-consumed,
        late_counter_admissions=admitted,
        guest_instructions=0,Unicorn_runs=0,parent_guest_replay=0,old_C_replay=0,allocation_return_services=0,
        callee_write_replay=0,ERET_executed=False,target_saved_before_compare=True)
    save(args.output/'checks.json',report);print(json.dumps(report,indent=2))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--targets',type=Path,default=Path('../../ane-mmu-runtime-thread-svc'))
    p.add_argument('--output',type=Path,default=Path('../../ane-mmu-runtime-thread-schedule'))
    p.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    p.add_argument('--last-stage',help='merge only the cached SVC schedule stages through this explicit name')
    p.add_argument('--cached-reference',action='store_true');check(p.parse_args())
