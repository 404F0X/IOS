"""Actual SYSCTL-completion phase writer -> retained normal IOBuffer zone.

The parent empty-inventory function component remains explicitly separate
from native IOKit startup.  No phase value is written directly by Python.
"""
from __future__ import annotations
import argparse
import copy
import ctypes as C
import json
from pathlib import Path
import subprocess

import communication_zone_inventory as parent
from communication_zone_execute import execute
from community_irq_copy import DA,sign
from community_packet import IA
from accessor import blend

B=parent.B
PHASE=parent.PHASE
PHASE_WRITER,AFTER_PHASE=B+0x8730d08,B+0x8730d0c
SECURITY=B+0x79d6a40
META,ZONE,VTABLE_SLOT=B+0xaba3f60,B+0x7a99908,B+0x7a99988
STACK,END=0x8060000,0x8064000
save=parent.parent.parent.parent.save
load=parent.parent.parent.parent.load
delta=parent.parent.parent.parent.delta
put=parent.parent.parent.parent.parent.put


class Bus(parent.Bus):
    def write(self,pc,a,n,value):
        if any(lo<=a and a+n<=hi for lo,hi in ((PHASE,PHASE+4),(STACK,END),(SECURITY,SECURITY+4))):
            value&=(1<<(n*8))-1;put(self.memory,a,value,n)
            self.accesses.append(dict(op='write',pc=pc,address=a,width=n,value=value))
        else:super().write(pc,a,n,value)


def binding(kernel):
    im,code,rows,sizes,published,maximum=parent.binding(kernel)
    new=im.window(0x8730d08,0x8730d0c)
    for row in new:code[row['pc']]=bytes.fromhex(row['bytes']);rows.append(row)
    method=im.fixup(VTABLE_SLOT)
    assert (method['auth'],method['key'],method['diversity'],method['addrdiv'])==(1,0,0x1601,1)
    for start in (0x802f57c,0x8653214,method['target']-B,0x8088eb0,0x8089564,0x808534c,0x81383c4):
        end=parent.parent.function_end(im.raw,im.outer,B+start)
        for row in im.window(start,end-B):code[row['pc']]=bytes.fromhex(row['bytes']);rows.append(row)
    code.setdefault(AFTER_PHASE,b'')
    for a,n in ((PHASE,4),(STACK,END-STACK),(SECURITY,4),(VTABLE_SLOT,8)):
        for page in range(a&~4095,(a+n+4095)&~4095,4096):code.setdefault(page,b'')
    return im,code,rows,sizes,published,maximum


def restore(kernel,checkpoint,*,include_parent=False):
    saved=load(checkpoint)
    assert saved['provenance']=='AVD_EMPTY_INVENTORY_COMPONENT_WITH_REAL_SYSCTL_PHASE_WRITER'
    old=parent.restore(kernel,saved['parent_checkpoint'])
    _,code,_,sizes,published,maximum=binding(kernel)
    bus=Bus(sizes['inner'],published,maximum);bus.memory=old['bus'].memory
    before=dict(bus.memory)if include_parent else None
    for d in saved['memory_delta']:
        bus.memory.update({d['address']+j:v for j,v in enumerate(bytes.fromhex(d['bytes']))})
    result=dict(bus=bus,frame=saved['frame'],registers=saved['registers'],code=code,
        caller_frame=saved['caller_frame'],factory_frame=saved['factory_frame'],
        native_frames=saved['native_frames'],input_abi=saved['input_abi'],stop=saved['stop'])
    if include_parent:result['parent_memory']=before
    return result


def check_restore(kernel,output,checks):
    """One new full-RAM proof from recorded writes, not guest execution."""
    out=Path(output);saved=load(out/'checkpoint.json.gz')
    state=restore(kernel,out/'checkpoint.json.gz',include_parent=True)
    expected=state['parent_memory'];admissions={a['address']:a for a in saved['input_abi']['admissions']}
    before_stage={
        '03-real-zone-with-fresh-security-declaration':SECURITY,
        '06-real-IOBuffer-virtual-allocator':VTABLE_SLOT,
        '10-real-zone-expand-with-original-image-literal':B+0x700d928}
    for stage in saved['stages']:
        if stage['name']in before_stage:
            admission=admissions[before_stage[stage['name']]]
            raw=bytes.fromhex(admission['bytes'])if'bytes'in admission else admission['value'].to_bytes(admission['size'],'little')
            expected.update({admission['address']+j:v for j,v in enumerate(raw)})
        result=load(out/(stage['name']+'.json.gz'))
        for event in result['accesses']:
            if event['op']=='write':put(expected,event['address'],event['value'],event['width'])
    assert expected==state['bus'].memory
    assert state['frame']==saved['frame'] and state['registers']==saved['registers']
    checks.update(full_RAM_restoration_equal_to_admissions_and_recorded_target_writes=True,
        restored_RAM_bytes=len(expected))
    save(out/'checks.json',checks);print(json.dumps(checks,indent=2));return checks


def check_saved(kernel,output):
    """Check only saved new execution; target instructions are never rerun."""
    out=Path(output)
    if(out/'checks.json').exists():
        checks=load(out/'checks.json');assert checks['status']=='PASS'
        if not checks.get('full_RAM_restoration_equal_to_admissions_and_recorded_target_writes'):
            return check_restore(kernel,out,checks)
        print(json.dumps(dict(checks,cached=True),indent=2));return checks
    for name in ('prefix-checks.json','self-publish-checks.json','constructor-return-checks.json'):
        assert load(out/name)['status']=='PASS'
    saved=load(out/'checkpoint.json.gz');state=restore(kernel,out/'checkpoint.json.gz')
    memory=state['bus'].memory;z=parent.ARRAY+38*parent.STRIDE;thread=parent.parent.THREAD
    number=lambda a,n:int.from_bytes(bytes(memory[a+j]for j in range(n)),'little')
    assert saved['stop']==dict(kind='memory',pc=B+0x81383e4,address=B+0xab4d000,width=8,first_missing=B+0xab4d000)
    assert all(B+0xab4d000+j not in memory for j in range(8))
    returned=load(out/'static-metaclass-returned.json.gz')
    # Reconstruct the already-accepted input to this NEW allocator invocation
    # from this exact parent lifecycle's deltas; no donor Bus is involved.
    initial={}
    for snapshot in (load(saved['parent_checkpoint']),returned):
        for block in snapshot['memory_delta']:
            a=block['address'];raw=bytes.fromhex(block['bytes'])
            for p in range(max(a,z),min(a+len(raw),z+0xc0)):initial[p]=raw[p-a]
    assert len(initial)==0xc0
    zone=C.create_string_buffer(bytes(initial[z+j]for j in range(0xc0)),0xc0)
    subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
        str(Path(__file__).with_suffix('.c')),'-o',str(out/'communication_zone_phase.so')],check=True)
    lib=C.CDLL(str((out/'communication_zone_phase.so').resolve()))
    request=(C.c_uint64*3)()
    lib.iobuffer_zone_allocation_request.argtypes=[C.c_void_p,C.POINTER(C.c_uint64)]
    lib.iobuffer_zone_allocation_request(zone,request)
    entry=load(out/'06-real-IOBuffer-virtual-allocator.json.gz')['frame']
    assert list(request)==entry['x'][:3]==[z,number(z+8,8),4]
    preempt=C.c_uint32(load(out/'constructor-return-checks.json')['preemption'])
    lib.zone_empty_uncached_allocation.argtypes=[C.c_void_p,C.POINTER(C.c_uint32)]
    assert lib.zone_empty_uncached_allocation(zone,C.byref(preempt))==0
    expand=load(out/'09-real-zone-expand-locked-to-runtime-dependency.json.gz')['incoming_frame']
    ze=expand['sp']-0xe0;context=C.create_string_buffer(24)
    lib.zone_begin_expansion.argtypes=[C.c_void_p,C.POINTER(C.c_uint32),C.c_uint64,C.c_void_p,C.c_uint64,C.c_uint16]
    assert lib.zone_begin_expansion(zone,C.byref(preempt),ze,context,thread,number(thread+0xc0,2))==0
    assert zone.raw==bytes(memory[z+j]for j in range(0xc0))
    assert context.raw==bytes(memory[ze+j]for j in range(24))
    assert preempt.value==number(thread+0x1a8,4)==0
    assert number(z+0x80,4)==0x02020144 and number(parent.LOCK,8)==0
    assert number(ZONE,8)==number(z,8)==z
    assert state['frame']==saved['frame'] and state['registers']==saved['registers']
    factory_sp=saved['factory_frame']['sp']
    # No successor overwrites the live outer caller above the paused factory.
    for name in ('05-resume-original-IOBuffer-factory','06-real-IOBuffer-virtual-allocator',
                 '07-real-native-zone-allocation','08-real-uncached-zone-slow-allocation',
                 '09-real-zone-expand-locked-to-runtime-dependency','10-real-zone-expand-with-original-image-literal',
                 '11-real-early-random-native-guard'):
        result=load(out/(name+'.json.gz'))
        assert not any(e['op']=='write'and factory_sp<=e['address']<0x790000 for e in result['accesses'])
    checks=dict(status='PASS',new_retired_instructions=sum(s['instructions']for s in saved['stages']),
        old_cases_reexecuted=0,phase=number(PHASE,4),phase_writer=PHASE_WRITER,
        explicit_empty_inventory_component=True,native_full_startup_completed=False,
        IOBuffer_static_constructor_returned=True,IOBuffer_zone_global_published=True,
        zone=z,zone_stats=number(z+8,8),zone_stats_backing_produced=False,
        derived_vptr=number(META,8),zone_elem_size=number(z+0x34,2),zone_chunk_pages=number(z+0x38,2),
        independent_C_factory_request=True,independent_C_entire_zone_descriptor=True,
        independent_C_live_expander_context=True,preemption=preempt.value,all_zones_lock=number(parent.LOCK,8),
        zone_ticket=number(z+0x80,4),zone_lock_released_before_random=True,
        actual_expander=ze,restore_frame_and_RAM=True,outer_caller_stack_preserved=True,
        normal_communication_constructor_complete=False,successful_frame_resources=0,
        stop=saved['stop'],next_dependency='actual early_random prologue reads missing native stack guard@K+ab4d000; boot entropy follows',
        source='prng_random.c:186 early_random; zalloc.c:4764 zone_expand_locked; target8085718 ->81383c4')
    save(out/'checks.json',checks);return check_restore(kernel,out,checks)


def run(kernel,results_root,output):
    q,out=Path(results_root),Path(output);out.mkdir(parents=True,exist_ok=True)
    if (out/'checks.json').exists():
        checks=load(out/'checks.json');print(json.dumps(dict(checks,cached=True),indent=2));return checks
    save(out/'experiment.json',dict(
        hypothesis='the actual dispatcher completion store, under an explicit completed-SYSCTL method context, produces phase15 before the retained normal IOKit zone method resumes; next unprovided zone/runtime dependencies remain strict',
        expected='8730d08 writes15; normal zone skips LOCKDOWN name-copy, produces name/stats or stops at a genuine missing runtime input; pending class/factory/caller stacks retain their lifetimes',
        reject='phase0 on normal IOKit path, importing another Bus phase/RAM, reconstructing whole startup from a tail ABI, supplying final zone/VM output',
        ABI='finite dispatcher completion-side-effect ABI: X19=SYSCTL15, X20=startup_phase page, PC8730d08, stop before epilogue; preceding records/log remain outside this function component',
        native_order='SYSCTL15 completion -> PE_init_iokit -> InitIOKit -> IOLibInit -> EARLY_BOOT16',
        parent_inventory='explicit empty-inventory COMPONENT, not native boot reconstruction',old_cases_reexecuted=0))
    source=q/'avd-communication-zone-inventory/checkpoint.json.gz'
    old=parent.restore(kernel,source);im,code,rows,sizes,published,maximum=binding(kernel)
    bus=Bus(sizes['inner'],published,maximum);bus.memory=old['bus'].memory;before=dict(bus.memory)
    registers=dict(old['registers']);pending=copy.deepcopy(old['frame'])
    native={'original_phase_missing':pending};stages=[];all_accesses=[];admissions=[]
    assert pending['pc']==B+0x808a664 and all(PHASE+j not in bus.memory for j in range(4))
    thread=parent.parent.THREAD
    number=lambda a,n:int.from_bytes(bytes(bus.memory[a+j]for j in range(n)),'little')
    assert number(thread+0x1a8,4)==0 and number(parent.LOCK,8)==0

    def stage(name,frame,boundaries=()):
        path=out/(name+'.json.gz');bank=dict(registers)
        if path.exists():
            result=load(path);assert result['incoming_frame']==frame and result['registers_before']==bank
            written=set()
            for e in result['accesses']:
                if e['op']=='write':
                    put(bus.memory,e['address'],e['value'],e['width']);written.update(range(e['address'],e['address']+e['width']))
                else:
                    raw=e['value'].to_bytes(e['width'],'little')
                    assert all(a in written or bus.memory.get(a)==v for a,v in zip(range(e['address'],e['address']+e['width']),raw))
            assert all(code.get(t['pc'],b'').hex()==t['bytes']for t in result['trace'])
            registers.clear();registers.update(result['registers'])
        else:
            bus.accesses=[];result=execute(code,frame,bus,registers,boundaries=boundaries)
            result.update(incoming_frame=copy.deepcopy(frame),registers_before=bank,accesses=copy.deepcopy(bus.accesses))
            save(path,result)
        stages.append(dict(name=name,instructions=result['retired_instructions'],stop=result['stop']))
        all_accesses.extend(result['accesses']);return result

    def snapshot(name,result):
        saved=dict(provenance='AVD_EMPTY_INVENTORY_COMPONENT_WITH_REAL_SYSCTL_PHASE_WRITER',
            parent_checkpoint=str(source),frame=result['frame'],stop=result['stop'],registers=dict(registers),
            memory_delta=delta(before,bus.memory),caller_frame=old['caller_frame'],factory_frame=old['factory_frame'],
            native_frames=copy.deepcopy(native),stages=copy.deepcopy(stages),
            native_runtime_history=old['native_runtime_history'],
            input_abi=dict(inherited=old['input_abi'],
                admissions=copy.deepcopy(admissions),
                phase_method_context=dict(entry=PHASE_WRITER,stop_before_epilogue=AFTER_PHASE,X19=15,X20=B+0x7a92000,
                    origin='explicit completed SYSCTL dispatcher tail ABI; real target store, not observed full startup'),
                phase_produced_by_target=all(PHASE+j in bus.memory for j in range(4)),
                native_full_startup_completed=False,native_inventory_known=False))
        save(out/name,saved);return saved

    snapshot('native-phase-missing.json.gz',dict(frame=pending,stop=old['stop']))
    frame=copy.deepcopy(pending);frame.update(pc=PHASE_WRITER,sp=END-0x100)
    frame['x'][19]=15;frame['x'][20]=B+0x7a92000
    phase_result=stage('01-real-SYSCTL-completion-phase-store',frame,(AFTER_PHASE,))
    assert phase_result['stop']==dict(kind='component_boundary',pc=AFTER_PHASE)
    assert number(PHASE,4)==15
    result=stage('02-real-normal-zone-after-SYSCTL-phase',pending)
    assert result['stop']==dict(kind='memory',pc=B+0x808a978,address=SECURITY,width=2,first_missing=SECURITY)
    native['zone_security_declaration_missing']=copy.deepcopy(result['frame'])
    snapshot('native-security-declaration-missing.json.gz',result)
    subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
        str(Path(__file__).with_suffix('.c')),'-o',str(out/'communication_zone_phase.so')],check=True)
    lib=C.CDLL(str((out/'communication_zone_phase.so').resolve()))
    z=pending['x'][22];name=pending['x'][27];size=pending['x'][26];flags=pending['x'][25]
    if not(out/'prefix-checks.json').exists():
        lib.sysctl_dispatch_completion.restype=C.c_uint32
        assert lib.sysctl_dispatch_completion()==number(PHASE,4)
        lib.zone_phase_prefix.argtypes=[C.c_void_p]+[C.c_uint64]*6+[C.c_int16]
        zone=C.create_string_buffer(bytes(before[z+j]for j in range(0xc0)),0xc0)
        assert lib.zone_phase_prefix(zone,name,size,flags,parent.ARRAY,z,B+0xac167b8,number(parent.parent.CPU,2))==0
        assert zone.raw==bytes(bus.memory[z+j]for j in range(0xc0))
        assert all(bus.memory[a]==v for a,v in before.items()if not z<=a<z+0xc0)
        prefix_checks=dict(status='PASS',new_retired_instructions=sum(s['instructions']for s in stages),
            actual_phase_writer=PHASE_WRITER,phase=number(PHASE,4),independent_C_full_descriptor_equal=True,
            original_caller_and_factory_RAM_unchanged=True,preemption=number(thread+0x1a8,4),all_zones_lock=number(parent.LOCK,8),
            zone_self=number(z,8),zone_stats=number(z+8,8),zone_stats_backing_produced=False,
            elem_size=number(z+0x34,2),chunk_pages=number(z+0x38,2),chunk_elements=number(z+0x3a,2),
            stop=result['stop'],old_cases_reexecuted=0)
        save(out/'prefix-checks.json',prefix_checks)
    save(out/'experiment-security-declaration.json',dict(
        hypothesis='the parent explicitly-empty zone inventory can be extended with its not-yet-used selected security slot compiler initializer; actual zone_create then consumes it until the next missing runtime policy',
        declaration='zone_security_array[MAX_ZONES] uniform initializer, zalloc.c:504-512',
        lifecycle='same EMPTY-INVENTORY FUNCTION COMPONENT; not post-zone_bootstrap live security randomization',
        expected='target consumes exact target declaration for fresh ID38, continuing normal creation without a supplied zone or VM result',
        reject='reset existing selected security state or treat the cold declaration as observed native IOKit policy'))
    data=im.read(SECURITY,4)
    assert all(SECURITY+j not in bus.memory for j in range(4))
    bus.memory.update({SECURITY+j:v for j,v in enumerate(data)})
    admissions.append(dict(address=SECURITY,size=4,bytes=data.hex(),
        source='target compiled zone_security_array fresh ID38 declaration; explicit empty-inventory component',
        native_runtime_policy=False))
    before_publish=bytes(bus.memory[z+j]for j in range(0xc0));preemption_before=number(thread+0x1a8,4)
    result=stage('03-real-zone-with-fresh-security-declaration',result['frame'],(B+0x802f57c,))
    # A previously saved native unbound-callee stop is the same function entry
    # as the new intentional boundary. Its target result is reused, not replayed.
    assert result['frame']['pc']==B+0x802f57c and result['stop']['kind']in('unbound_code','component_boundary')
    if not(out/'self-publish-checks.json').exists():
        lib.zone_self_publish.argtypes=[C.c_void_p,C.c_uint64,C.POINTER(C.c_uint32),C.c_uint16]
        zone=C.create_string_buffer(before_publish,0xc0);preempt=C.c_uint32(preemption_before)
        assert lib.zone_self_publish(zone,z,C.byref(preempt),int.from_bytes(data[:2],'little'))==0
        assert zone.raw==bytes(bus.memory[z+j]for j in range(0xc0))
        assert preempt.value==number(thread+0x1a8,4)==1 and number(z,8)==z
        save(out/'self-publish-checks.json',dict(status='PASS',new_retired_instructions=result['retired_instructions'],
            independent_C_full_descriptor_equal=True,preemption=preempt.value,zone_self=z,
            zone_ticket=number(z+0x80,4),zone_global_published=False,stop=result['stop']))
    snapshot('zone-self-awaits-ticket-unlock.json.gz',result)
    before_unlock_zone=bytes(bus.memory[z+j]for j in range(0xc0))
    before_unlock_meta=bytes(bus.memory[META+j]for j in range(40))
    before_unlock_preempt=number(thread+0x1a8,4)
    result=stage('04-real-ticket-unlock-and-static-metaclass-continuation',result['frame'],
        (parent.parent.parent.RETURN,))
    assert result['stop']==dict(kind='component_boundary',pc=parent.parent.parent.RETURN)
    assert result['frame']['sp']==parent.parent.parent.END-0x1000
    assert number(ZONE,8)==z and number(thread+0x1a8,4)==0
    if not(out/'constructor-return-checks.json').exists():
        lib.zone_unlock_and_metaclass_return.argtypes=[C.c_void_p,C.POINTER(C.c_uint32),C.c_uint64,
            C.POINTER(C.c_uint64),C.c_void_p,C.c_uint64]
        zone=C.create_string_buffer(before_unlock_zone,0xc0);meta=C.create_string_buffer(before_unlock_meta,40)
        preempt=C.c_uint32(before_unlock_preempt);global_zone=C.c_uint64()
        signed=sign(B+0x7a99920,blend(META,0xcda1),DA)
        assert lib.zone_unlock_and_metaclass_return(zone,C.byref(preempt),z,C.byref(global_zone),meta,signed)==0
        assert zone.raw==bytes(bus.memory[z+j]for j in range(0xc0))
        assert meta.raw==bytes(bus.memory[META+j]for j in range(40))
        assert global_zone.value==number(ZONE,8) and preempt.value==number(thread+0x1a8,4)
        save(out/'constructor-return-checks.json',dict(status='PASS',new_retired_instructions=result['retired_instructions'],
            independent_C_zone_metadata_global_equal=True,static_constructor_returned=True,
            zone=z,zone_global=ZONE,zone_global_writer=B+0x8652cbc,derived_vptr_writer=B+0x8652cd8,
            preemption=preempt.value,ticket=number(z+0x80,4),actual_return_frame=result['frame']))
    native['completed_IOBuffer_static_ctor_return']=copy.deepcopy(result['frame'])
    snapshot('static-metaclass-returned.json.gz',result)
    result=stage('05-resume-original-IOBuffer-factory',copy.deepcopy(old['factory_frame']))
    assert result['stop']==dict(kind='memory',pc=B+0x865324c,address=VTABLE_SLOT,width=8,first_missing=VTABLE_SLOT)
    snapshot('factory-readonly-method-fixup.json.gz',result)
    fixup=im.fixup(VTABLE_SLOT)
    assert all(VTABLE_SLOT+j not in bus.memory for j in range(8))
    pointer=sign(fixup['target'],blend(VTABLE_SLOT,fixup['diversity']),IA)
    put(bus.memory,VTABLE_SLOT,pointer,8)
    admissions.append(dict(address=VTABLE_SLOT,size=8,value=pointer,fixup=fixup,
        source='immutable target format8 vtable method, signed under inherited Bus software IA profile'))
    result=stage('06-real-IOBuffer-virtual-allocator',result['frame'])
    assert result['frame']['pc']==B+0x8088eb0
    native['IOBuffer_native_zone_allocator_entry']=copy.deepcopy(result['frame'])
    snapshot('native-zone-allocator-entry.json.gz',result)
    result=stage('07-real-native-zone-allocation',result['frame'])
    assert result['frame']['pc']==B+0x8089564
    snapshot('native-zone-slow-allocator-entry.json.gz',result)
    result=stage('08-real-uncached-zone-slow-allocation',result['frame'])
    assert result['frame']['pc']==B+0x808534c
    native['IOBuffer_zone_expand_locked_entry']=copy.deepcopy(result['frame'])
    snapshot('native-zone-expand-locked-entry.json.gz',result)
    result=stage('09-real-zone-expand-locked-to-runtime-dependency',result['frame'])
    literal=B+0x700d928
    assert result['stop']==dict(kind='memory',pc=B+0x808543c,address=literal,width=8,first_missing=literal)
    snapshot('zone-expand-readonly-literal-missing.json.gz',result)
    assert all(literal+j not in bus.memory for j in range(8))
    literal_data=im.read(literal,8)
    sections=[section for image in im.images for section in image['sections']
        if section['va']<=literal and literal+8<=section['va']+section['size']]
    assert len(sections)==1 and not sections[0]['zero_fill']
    bus.memory.update({literal+j:v for j,v in enumerate(literal_data)})
    admissions.append(dict(address=literal,size=8,bytes=literal_data.hex(),section=sections[0],
        source='target file-backed numeric constant for zone_expand stack-local initialization; not runtime policy'))
    result=stage('10-real-zone-expand-with-original-image-literal',result['frame'])
    assert result['frame']['pc']==B+0x81383c4
    snapshot('native-early-random-entry.json.gz',result)
    result=stage('11-real-early-random-native-guard',result['frame'])
    snapshot('checkpoint.json.gz',result)
    save(out/'target-bindings.json',dict(words=rows,phase_writer=dict(pc=PHASE_WRITER,
        role='kernel_startup_initialize_upto final startup_phase=upto'),
        source='osfmk/kern/startup.c:419; osfmk/kern/zalloc.c:9470-9492',
        native_order_source='research/sep_ap/iokit_startup_context.py; accepted SYSCTL15-before-IOLibInit order'))
    target=dict(status='TARGET_SAVED',stages=stages,new_retired_instructions=sum(s['instructions']for s in stages),
        stop=result['stop'],phase=number(PHASE,4),preemption=number(thread+0x1a8,4),all_zones_lock=number(parent.LOCK,8),
        IOBuffer_static_constructor_returned=True,IOBuffer_zone_global_published=True,
        normal_communication_constructor_complete=False,successful_frame_resources=0,old_cases_reexecuted=0)
    save(out/'target-status.json',target)
    print(json.dumps(target,indent=2));return check_saved(kernel,out)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('kernel','results-root','output'):parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--check-saved',action='store_true')
    args=vars(parser.parse_args())
    if args.pop('check_saved'):check_saved(args['kernel'],args['output'])
    else:run(**args)
