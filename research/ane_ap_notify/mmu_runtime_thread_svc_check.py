"""Current-reset SVC transition/context prefix versus newly saved targets only."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
from mmu_runtime_callbacks_check import Memory,load,save,fetch
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed,snapshot
from mmu_runtime_peripherals import Architecture
from mmu_runtime_device_chain_check import plain

BANKS='currentel spsel daif sp_el0 sp_el1 vbar_el1 elr_el1 spsr_el1 esr_el1 far_el1 tpidrro_el0 cpacr_el1 fpsr fpcr'.split()
PROFILE='armv8.0-aarch64-el1t-no-routing'
class Frame(C.Structure):
    _fields_=[('x',U*31),('sp',U),('pc',U),('nzcv',U),('q',C.c_ubyte*512)]
class Bank(C.Structure):_fields_=[('values',U*len(BANKS)),('known',U)]
class Transition(C.Structure):
    _fields_=[('frame',Frame),('bank',Bank)]+[(n,U)for n in 'stop missing width'.split()]+[
        ('status',C.c_uint),('completed',C.c_uint)]
class Context(C.Structure):
    _fields_=[('frame',Frame)]+[(n,U)for n in 'context mode exception_class stop missing width reads writes actions'.split()]+[
        ('status',C.c_uint),('context_complete',C.c_uint)]

def number(value):return int(value,0)if isinstance(value,str)else int(value)
def frame(value):
    out=Frame();out.x[:]=[number(v)for v in value['x']]
    for name in ('sp','pc','nzcv'):setattr(out,name,number(value[name]))
    q=value['q'];q=bytes.fromhex(q)if isinstance(q,str)else b''.join(number(v).to_bytes(16,'little')for v in q)
    assert len(q)==512;out.q[:]=q;return out
def bank(arch):
    out=Bank()
    for i,name in enumerate(BANKS):
        value=arch['values'].get(name,arch['inputs'].get(name))
        if type(value)is int:out.values[i]=value;out.known|=1<<i
    return out
def beats(rows):
    return [[kind,pc,address+j,min(8,width-j),data[2*j:2*min(j+8,width)]]
            for kind,pc,address,width,data in rows for j in range(0,width,8)]
def same_ram(left,right):
    total=0
    for (a,data),(b,wanted)in zip(left,right,strict=True):
        assert a==b and data==wanted,('full RAM',hex(a));total+=len(data)
    return total

def eret_check(args):
    import mmu_runtime_timer_check as t
    before,target=load(args.before),load(args.target)
    initial=frame(before['frame']);initial_bank=bank(before['architecture'])
    raw=args.payload.read_bytes();image=t.macho(raw)
    word=int.from_bytes(t.read_va(raw,image['segments'],initial.pc,4),'little')
    assert word==0xd69f03e0
    assert before['architecture']['inputs']['exception_profile']==PROFILE
    assert not before['architecture']['values'].get('sp_current_opaque')
    args.output.mkdir(parents=True,exist_ok=True)
    save(args.output/'experiment.json',dict(
        hypothesis='actual restored EL1h Frame and selected context-produced bank execute exact ERET to their own EL1t PC/SP/PSTATE, preserving all GPR/SIMD and other state',
        before=str(args.before),target=str(args.target),word=hex(word),profile=PROFILE,
        input='before-ERET Frame and known-mask bank only; target after-state is comparison-only',
        new_RAM_inputs=0,new_register_inputs=0,new_worker_instructions=0,guest_instructions=0,Unicorn_runs=0,old_ABIs_rerun=0))
    compressed(args.output/'input-target.json.gz',dict(initial_frame=before['frame'],
        initial_architecture=before['architecture'],initial_ram=before['ram_overlay'],
        initial_device_io=before.get('device_io'),original_ERET_word=hex(word),target_path=str(args.target)))
    library=args.output/'reference.so'
    built=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
        str(Path(__file__).with_name('mmu_runtime_thread_svc.c')),'-o',str(library)],capture_output=True,text=True)
    (args.output/'build.log').write_text(built.stdout+built.stderr);assert not built.returncode,built.stderr
    lib=C.CDLL(str(library.resolve()))
    lib.runtime_thread_eret_transition.argtypes=[C.POINTER(Frame),C.POINTER(Bank),C.c_uint,U,C.POINTER(Transition)]
    observed=Transition()
    status=lib.runtime_thread_eret_transition(C.byref(initial),C.byref(initial_bank),1,word,C.byref(observed))
    compressed(args.output/'C-observed.json.gz',dict(status=status,result=plain(observed)))
    assert status==observed.status==0 and observed.completed==1
    assert bytes(observed.frame)==bytes(frame(target['frame'])),'complete ERET Frame'
    assert observed.frame.x[:]==initial.x[:]and bytes(observed.frame.q)==bytes(initial.q),'all31 GPR/32 SIMD'
    assert bytes(observed.bank)==bytes(bank(target['architecture'])),'complete known-mask bank'
    produced=dict(sp_el1=initial.sp,currentel=4,spsel=0,daif=observed.bank.values[2])
    expected_values=copy.deepcopy(before['architecture']['values']);expected_values.update(produced)
    assert expected_values==target['architecture']['values'],'all architectural values'
    for name in ('inputs','translation_domain'):
        assert before['architecture'][name]==target['architecture'][name],name
    events=target['architecture']['events'];old_events=before['architecture']['events']
    assert len(events)==len(old_events)+1 and events[:-1]==old_events
    event=events[-1]
    assert event['mnemonic']=='eret'and number(event['word'])==word and number(event['pc'])==initial.pc
    assert event['bank_writes']=={name:hex(value)for name,value in produced.items()}
    assert before['ram_overlay']==target['ram_overlay'],'ERET RAM preservation'
    assert before.get('device_io')==target.get('device_io'),'ERET Device preservation'
    assert before.get('mmio_writes')==target.get('mmio_writes'),'ERET MMIO preservation'
    report=dict(status='PASS_SAME_RESET_ERET_TRANSITION',entry=hex(initial.pc),pc=hex(observed.frame.pc),
        sp=hex(observed.frame.sp),nzcv=observed.frame.nzcv,currentel=observed.bank.values[0],
        spsel=observed.bank.values[1],daif=hex(observed.bank.values[2]),
        unknown_FAR_preserved=not bool(observed.bank.known&(1<<9)),all31_GPR_32_SIMD_preserved=True,
        full_RAM_bytes=sum(len(bytes.fromhex(row['data']))for row in before['ram_overlay']),
        complete_bank_matches=True,inputs_domain_Device_preserved=True,new_worker_instructions=0,
        new_RAM_inputs=0,new_register_inputs=0,guest_instructions=0,Unicorn_runs=0,old_ABIs_rerun=0)
    save(args.output/'checks.json',report);print(report)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('before','delivered','target','source'):
        p.add_argument('--'+name,type=Path)
    p.add_argument('--eret',action='store_true',help='only new before/after ERET transition; do not execute SVC/context')
    p.add_argument('--resume',action='store_true',help='only new saved92804/92C20 continuation; skip previous SVC comparison')
    p.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    p.add_argument('--output',type=Path)
    args=p.parse_args()
    if args.eret:
        assert args.before and args.target,'ERET requires its own before and target snapshots'
        if args.output is None:args.output=Path('../../ane-mmu-runtime-thread-svc/C-ERET')
        eret_check(args);return
    assert args.target and args.source,'context requires original target and source words'
    if args.output is None:args.output=Path('../../ane-mmu-runtime-thread-svc')/('C-'+args.target.name.split('.')[0]if args.resume else'C')
    args.output.mkdir(parents=True,exist_ok=True)
    target,source=load(args.target),load(args.source)
    before=delivered=None;entry=frame(target['initial_frame'])
    if not args.resume:
        assert args.before and args.delivered,'first SVC comparison requires before and delivered snapshots'
        before,delivered=load(args.before),load(args.delivered)
        prior=frame(before['frame']);banks=bank(before['architecture'])
        assert bytes(entry)==bytes(frame(delivered['frame']))
        assert delivered['architecture']=={k:target['initial_architecture'][k]for k in delivered['architecture']}
    save(args.output/'experiment.json',dict(
        hypothesis='current EL1t SVC0 produces the native trap banks and its own vector saves the exact GPR/system context prefix before the first missing architectural read',
        before=str(args.before),delivered=str(args.delivered),target=str(args.target),
        source=str(args.source),profile=PROFILE,context_input='only new vector target.initial_ram and delivered current Frame/bank',
        old_worker_or_constructor_state_imported=False,filled_register_values=0,
        guest_instructions=0,Unicorn_runs=0,parent_guest_replay=0,
        previous_transition_C_reexecuted=False if args.resume else None,
        expected_stop=target['frame']['pc'],expected_error=target['error'],expected_detail=target['detail']))
    compressed(args.output/'input-target.json.gz',dict(before=before,delivered=delivered,
        initial_ram=target['initial_ram'],initial_architecture=target['initial_architecture'],
        initial_frame=target['initial_frame'],original_accesses=target['accesses'],
        original_frame=target['frame'],original_error=target['error'],original_detail=target['detail']))
    library=args.output/'reference.so'
    built=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
        str(Path(__file__).with_name('mmu_runtime_thread_svc.c')),'-o',str(library)],capture_output=True,text=True)
    (args.output/'build.log').write_text(built.stdout+built.stderr);assert built.returncode==0,built.stderr
    lib=C.CDLL(str(library.resolve()))
    lib.runtime_thread_svc_transition.argtypes=[C.POINTER(Frame),C.POINTER(Bank),C.c_uint,U,C.POINTER(Transition)]
    lib.runtime_thread_svc_context.argtypes=[C.POINTER(Bus),C.POINTER(Frame),C.POINTER(Context)]
    transition=None
    if not args.resume:
        transition=Transition()
        assert lib.runtime_thread_svc_transition(C.byref(prior),C.byref(banks),1,0xd4000001,C.byref(transition))==0
        assert transition.completed==1 and bytes(transition.frame)==bytes(entry),'transition Frame'
        delivered_bank=bank(delivered['architecture'])
        assert bytes(transition.bank)==bytes(delivered_bank),'transition bank and unknown-register mask'
        assert before['ram_overlay']==delivered['ram_overlay'],'SVC changed RAM'
        assert before.get('device_io')==delivered.get('device_io'),'SVC changed Device'
        assert before['architecture']['translation_domain']==delivered['architecture']['translation_domain']
        assert prior.x[:]==entry.x[:]and bytes(prior.q)==bytes(entry.q),'SVC GPR/SIMD preservation'
        assert len(delivered['architecture']['events'])==len(before['architecture']['events'])+1
        expected_inputs=copy.deepcopy(before['architecture']['inputs']);expected_inputs['exception_profile']=PROFILE
        assert expected_inputs==delivered['architecture']['inputs']
    raw=args.payload.read_bytes();memory=Memory(target,source,raw)
    memory.arch=Architecture(source['words']);memory.arch.restore(target['initial_architecture']);memory.arch.bus=memory
    context_seed=memory.read(entry.x[0],0x348)if entry.pc==0x92c20 else None
    accesses=[];actions=[];strict=[];errors=[]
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
            assert kind==8
            out[0]=memory.arch.operation(pc,operand,0,0)
            actions.append(dict(kind=kind,pc=hex(pc),word=hex(operand),value=hex(out[0])));return 1
        except KeyError as e:strict.append(['action',kind,pc,operand,str(e)]);return 0
        except Exception as e:errors.append(repr(e));return 0
    bus=Bus(None,read,read,write,action);context=Context()
    status=lib.runtime_thread_svc_context(C.byref(bus),C.byref(entry),C.byref(context))
    compressed(args.output/'C-observed.json.gz',dict(transition=plain(transition)if transition else None,context=plain(context),
        status=status,accesses=accesses,actions=actions,strict=strict,errors=errors,
        architecture=memory.arch.state(),final_ram=snapshot(memory)))
    assert not errors,errors
    native_error=target['error'];stop_pc=number(target['frame']['pc'])
    if native_error==1:
        mnemonic=next(row[2]for row in source['words']if number(row[0])==stop_pc)
        expected_status=2 if mnemonic.startswith('st')else 1
    else:expected_status=3 if native_error==3 else 0 if native_error==0 else None
    assert status==context.status==expected_status,('strict original boundary',status,native_error)
    assert context.stop==number(target['frame']['pc']) and context.missing==number(target['detail'])
    if status:assert context.width==8 and len(strict)==1
    else:assert context.width==0 and not strict and context.context_complete==1
    assert bytes(context.frame)==bytes(frame(target['frame'])),'complete stopped Frame'
    wanted=[row for row in target['accesses']if not fetch(row)and row[0]in ('r','w')]
    assert beats(accesses)==beats(wanted),'exact ordered full memory accesses'
    expected_blocks=[(number(r['address']),bytearray.fromhex(r['data']))for r in target['ram_overlay']]
    compared=same_ram(memory.blocks,expected_blocks)
    assert memory.arch.state()==target['architecture'],'complete architecture events/bank/domain'
    assert target['initial_device_io']==target['device_io'],'Device unchanged'
    assert target['initial_architecture']['translation_domain']==target['architecture']['translation_domain']
    if context_seed is not None:
        final_context=memory.read(context.context,0x348)
        assert final_context[:0x118]==context_seed[:0x118],'previous280-byte prefix changed'
        assert final_context[0x328:]==context_seed[0x328:],'reserved32-byte context tail changed'
    transition_receipt=None
    if transition:transition_receipt=dict(pc=hex(transition.frame.pc),sp=hex(transition.frame.sp),
        elr=hex(transition.bank.values[6]),spsr=hex(transition.bank.values[7]),esr=hex(transition.bank.values[8]),
        unknown_FAR_preserved=not bool(transition.bank.known&(1<<9)))
    checks=dict(status='PASS_SAME_RESET_SVC_CONTEXT_CONTINUATION'if args.resume else'PASS_SAME_RESET_SVC_TRANSITION_VECTOR_PREFIX',
        transition=transition_receipt,
        context=hex(context.context),stop=hex(context.stop),missing_word=hex(context.missing),
        context_complete=bool(context.context_complete),
        full_context_bytes_compared=0x348 if context_seed is not None else None,
        prior_GPR_system_prefix_preserved=True if context_seed is not None else None,
        reserved_context_tail_preserved=True if context_seed is not None else None,
        explicit_FP_input_values={name:target['initial_architecture']['values'].get(name,
            target['initial_architecture']['inputs'].get(name))for name in ('fpsr','fpcr')}if context_seed is not None else None,
        newly_saved_bytes=sum(row[3]for row in accesses if row[0]=='w'and context.context<=row[2]<context.context+0x348)if context_seed is not None else None,
        prefix_system_and_GPR_bytes=sum(row[3]for row in accesses if row[0]=='w'and
            context.context and context.context<=row[2]<context.context+0x118),full_RAM_bytes=compared,
        ordered_writes=sum(row[0]=='w'for row in accesses),ordered_reads=sum(row[0]=='r'for row in accesses),
        architecture_reads=len(actions),original_instructions=sum(fetch(row)for row in target['accesses']),
        filled_register_values=0,guest_instructions=0,Unicorn_runs=0,old_ABIs_rerun=0)
    save(args.output/'checks.json',checks);print(checks)

if __name__=='__main__':main()
