"""Read new saved context/start runs; compare independent CPU/thread/lock C."""
import argparse,ctypes as C,gzip,json,subprocess
from collections import Counter
from pathlib import Path
import driver_start_context as m


def document(path):
    with gzip.open(path,'rt') if path.suffix=='.gz' else path.open() as stream:return json.load(stream)


def check(kernel,output):
    saved,state,frame,code=m.restore(output/'current.json.gz')
    checks=document(output/'checks.json')
    made,published,_=m.load(output/'AP-context-published.json.gz')
    native,initial,initial_frame=m.load(output/'native-start-TPIDR-missing.json.gz')
    assert initial_frame['pc']==m.B+0x802dc28 and made['pending_original_frame']==initial_frame
    assert saved['arch']==dict(tpidr_el1=m.THREAD)
    assert saved['keys']==native['keys']==made['keys']
    assert frame['sp']<0x800000 and made['frame']['sp']>=0x1600000
    get=lambda st,address,width:bytes(st.memory[address+j] for j in range(width))
    num=lambda st,address,width=8:int.from_bytes(get(st,address,width),'little')
    assert num(published,m.CPU+0x28)==m.THREAD and num(published,m.THREAD+0x1a0)==m.CPU
    assert num(published,m.THREAD+0x4a0,4)==0xfffff
    assert num(state,m.THREAD+0x1a8,4)==num(state,m.THREAD+0x204,4)==0
    assert all(state.memory[a]==initial.memory[a] for a in range(m.registry.THREAD,m.registry.THREAD+0x500))
    # Independent readable C, with no imports of another Bus's object bytes.
    library=output/'driver_start_context.so'
    command=['gcc','-std=c11','-Wall','-Wextra','-Werror','-shared','-fPIC','-O2',
        str(Path(m.__file__).with_suffix('.c')),str(m.ctor.ROOT/'research/ane_sender/initializer_registry_thread.c'),'-o',str(library)]
    result=subprocess.run(command,text=True,capture_output=True)
    (output/'build-reference.log').write_text(result.stdout+result.stderr);assert result.returncode==0,result.stderr
    lib=C.CDLL(str(library))
    lib.ap_boot_thread.argtypes=[C.c_void_p,C.c_uint64,C.c_void_p]
    lib.ane_start_context_cpu.argtypes=[C.c_void_p,C.c_void_p,C.c_uint64,C.c_void_p]
    lib.ane_start_context_rwlock.argtypes=[C.c_void_p,C.c_void_p,C.c_uint]
    inputs={r['address']:bytes.fromhex(r['bytes']) for r in made['inputs']}
    thread_C=C.create_string_buffer(0x578);lib.ap_boot_thread(inputs[m.TEMPLATE],m.CPU,thread_C)
    assert thread_C.raw==get(published,m.THREAD,0x578)
    cpu_C=C.create_string_buffer(0x430)
    lib.ane_start_context_cpu(inputs[m.CPU],inputs[m.B+0x700e7f0],m.THREAD,cpu_C)
    assert cpu_C.raw==get(published,m.CPU,0x430)
    # Execute only the independent C lock state machine over the actual new
    # ordered CAS sequence. The raw target owner/count stores are never replayed
    # into this C object; its complete state is compared at the end instead.
    lock=m.B+0xaba21a0
    lock_C=C.create_string_buffer(get(published,lock,16),16)
    k=m.ctor.KC(kernel);seen=set();words={};stores=[];events=[];count=0
    operations={m.B+0x802dc80:1,m.B+0x802dd24:2,m.B+0x802e7e4:3}
    for row in checks['phases']:
        phase=document(output/row['checkpoint']);execution=phase['result']
        assert execution['retired_instructions']==row['instructions'];count+=row['instructions']
        for word in execution['trace']:
            pc=word['pc']
            if pc not in words:words[pc]=k.word(pc)[0]
            assert words[pc].hex()==word['bytes'],hex(pc)
            seen.add(pc)
        for access in phase['trace']:
            if access['op']!='store':continue
            stores.append(access)
            if access['pc'] in operations:
                assert access['address']==lock+8
                operation=operations[access['pc']]
                assert lib.ane_start_context_rwlock(lock_C,thread_C,operation)==0
                events.append(dict(operation=operation,pc=hex(access['pc']),target_store=access['value'],
                    C_state=int.from_bytes(lock_C.raw[8:12],'little')))
                assert int.from_bytes(lock_C.raw[8:12],'little')==access['value']
    assert count==3309==checks['instructions']
    assert lock_C.raw==get(state,lock,16) and thread_C.raw==get(state,m.THREAD,0x578)
    assert cpu_C.raw==get(state,m.CPU,0x430)
    counts=Counter(e['operation'] for e in events);assert counts=={1:1,2:6,3:7},counts
    owner=[r for r in stores if r['address']==lock+12]
    assert [(r['pc'],r['value']) for r in owner]==[(m.B+0x802dca8,0xfffff),(m.B+0x802e7b0,0)]
    # Original config returns to the real start caller, which then consumes
    # the missing provider resource property and takes its original error path.
    for pc in (0x7fc5a44,0x7fc5a54,0x7fc5a5c,0x814fa4c,0x802dc80,0x802dd24,0x802e7e4,
        0x8eb3040,0x8eb3170,0x861a584,0x8601398,0x86013a4,0x8eb3e30,0x8eb42bc,0xa169008):assert m.B+pc in seen,hex(pc)
    assert any(r['pc']==m.B+0x814fa34 and r['address']==m.B+0xabc8240 and r['value']==m.THREAD for r in stores)
    key=saved['pool']['IODeviceMemory'];assert num(state,m.B+0xaba23d0)==key
    assert any(r['pc']==m.B+0x861a584 and r['address']==m.B+0xaba23d0 and r['value']==key for r in stores)
    assert saved['result']['stop']==dict(kind='memory',pc=m.B+0xa169024,address=m.B+0xadf6390,width=8,first_missing=m.B+0xadf6390)
    assert m.B+0xadf6390 not in state.memory and m.boot.BOOT+0x60 not in state.memory
    assert num(state,m.ctor.OBJECT+0x15c,4)==0x100 and num(state,m.ctor.OBJECT+0xe118,4)==0xc0
    assert get(state,m.ctor.OBJECT,8)==get(initial,m.ctor.OBJECT,8)
    assert get(state,m.dt.start.PROVIDER,8)==get(initial,m.dt.start.PROVIDER,8)
    again=m.load(output/'current.json.gz')
    assert again[1].memory==state.memory and again[1].written==state.written and again[2]==frame
    report=dict(status='PASS',new_original_instructions=count,phases=len(checks['phases']),unique_words=len(words),old_inputs_reexecuted=0,
        boot_CPU=hex(m.CPU),boot_thread=hex(m.THREAD),actual_current_thread_MSR=hex(m.B+0x7fc5a44),arch=saved['arch'],
        C=dict(command=command,CPU_bytes_equal=0x430,thread_bytes_equal=0x578,lock_bytes_equal=16,ordered_lock_transitions=events),
        actual_owner_sequence=['0','0xfffff','0'],rwlock_count_final=0,preemption_count_final=0,
        original_live_config_returned=True,original_live_start_returned=False,original_start_error_branch=True,
        provider_memory='actual getDeviceMemoryWithIndex(0) returns NULL; new key produced, resource array absent',
        next_input=dict(stop=saved['result']['stop'],fileset='com.apple.iokit.IOSurface',factory='a169008..a16909c',
            caller='8eb42bc BL a169008, X0=1',required='actual metadata object adf6390 before virtual +68 allocator dispatch'),
        native_TPIDR_frame='native-start-TPIDR-missing.json.gz',native_pool_mutex_frame='native-pool-retire-lock-missing.json.gz',
        native_full_PE='../ane-driver-config-boot/native-PE-successor-missing.json.gz',restore_equal=True)
    (output/'independent-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    checks.update(status='PASS_NATIVE_REGISTRY_LOCK_CONFIG_RETURN_TO_IOSURFACE_METADATA_BOUNDARY',independent_checks='independent-checks.json',
        original_config_returned=True,original_start_returned=False,start_error_branch=True)
    (output/'checks.json').write_text(json.dumps(checks,indent=2)+'\n')
    experiment=document(output/'experiment.json');experiment['result']={k:report[k] for k in ('status','new_original_instructions','phases','original_live_config_returned','original_live_start_returned','old_inputs_reexecuted')}
    (output/'experiment.json').write_text(json.dumps(experiment,ensure_ascii=False,indent=2)+'\n')
    print(json.dumps({k:report[k] for k in ('status','new_original_instructions','phases','unique_words','original_live_config_returned','original_live_start_returned','old_inputs_reexecuted')},indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('kernel','output'):p.add_argument('--'+name,type=Path,required=True)
    check(**vars(p.parse_args()))
