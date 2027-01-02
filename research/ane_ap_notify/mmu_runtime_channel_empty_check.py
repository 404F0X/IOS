"""One new empty-channel7478 ABI on the completed producer Bus; no old rerun."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
import mmu_runtime_channel_ipc_check as ipc
import mmu_runtime_channel_connected_check as connected
import mmu_runtime_channel_handshake_host_check as host
from mmu_runtime_callbacks_check import load,save
from mmu_runtime_timer_check import pack,unpack
from mmu_runtime_device_mapper_check import U,Bus,compressed
from mmu_runtime_thread_svc_check import beats
from mmu_runtime_environment_check import Invoke

NAME='actual-host-empty-channels'

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--producer',type=Path,default=Path('../../ane-channel-pool-bootstrap/all-pools'))
    p.add_argument('--initialized',type=Path,default=Path('../../ane-channel-initialized'))
    p.add_argument('--connected',type=Path,default=Path('../../ane-channel-connected'))
    p.add_argument('--release',type=Path,default=Path('../../ane-runtime-release'))
    p.add_argument('--output',type=Path,default=Path('../../ane-channel-empty'))
    p.add_argument('--targets-only',action='store_true')
    p.add_argument('--cached-reference',action='store_true')
    p.add_argument('--reference-name',default='C')
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True)
    ancestor=a.producer/'consumer-input-after-producer.json.gz'
    source_inputs=[a.initialized/'source.json',a.release/'source.json',a.connected/'source.json']
    source_path=a.output/'source.json';input_path=a.output/(NAME+'-input.json.gz')
    target_path=a.output/(NAME+'-target.json.gz');observed_path=a.output/(NAME+'-'+a.reference_name+'.json.gz')
    if not source_path.exists():
        words={}
        for path in source_inputs:
            for row in load(path)['words']:
                if row[0]in words:assert words[row[0]][1]==row[1],('bound original words disagree',hex(row[0]))
                words[row[0]]=row
        save(source_path,dict(words=sorted(words.values()),source_inputs=[str(p)for p in source_inputs],
            ancestor=str(ancestor),entry='7478',modified_field='incoming caller private SP+48 channel count only',
            target_scope='original caller own saved return PC, or precise missing input',
            native_main_continued=False,producer_reexecuted=False,old_ABIs_replayed=0))
    source=load(source_path)
    if not input_path.exists():
        data=copy.deepcopy(load(ancestor));assert data['entry']==0x7478
        memory=unpack(data['ram']);address=data['sp']+0x48
        previous=bytes(memory[address+j]for j in range(8));assert int.from_bytes(previous,'little')==8
        memory.update((address+j,0)for j in range(8));data['ram']=pack(memory)
        data['empty_channel_ABI']=dict(address=address,before=previous.hex(),after=bytes(8).hex(),
            provenance='new explicitly empty function ABI on same producer-owned Bus; not eight-group successful initialization')
        data['scope']='7478 host through empty6CD8 branch, actual71EC/71F4 releases, final GPIO writes and original saved caller return'
        data['producer_reexecuted']=False
        save(a.output/'experiment.json',dict(
            hypothesis='actual6D50 CBZ skips grouping for count0, but original zero-size allocation, both real frees and final GPIO caller still execute',
            expected='current connected C with real allocator/release matches all nonstack accesses/RAM/Device/DAIF/actual return; unknown dependencies stay strict',
            ancestor=str(ancestor),only_RAM_change=dict(address=address,before=previous.hex(),after=bytes(8).hex()),
            new_hardware_inputs=0,new_storage_admissions=0,producer_reexecuted=False,old_ABIs_replayed=0,
            input_kind='explicit empty-channel function ABI, not a native8group result'))
        compressed(input_path,data)
    data=load(input_path)
    if not target_path.exists():
        assert not a.cached_reference,'raw target must be stored first'
        code={pc:bytes.fromhex(w)for pc,w,_,_ in source['words']}
        ins={pc:(m,o)for pc,_,m,o in source['words']}
        compressed(target_path,ipc.original(code,ins,data))
    target=load(target_path)
    if a.targets_only:
        print(dict(status='NEW_TARGET_SAVED',instructions=target['instructions_retired'],stop=hex(target['stop']),
            missing=hex(target['missing']),width=target['width']));return
    if not observed_path.exists():
        assert not a.cached_reference,'C output missing'
        d=Path(__file__).parent;library=a.output/('reference-'+a.reference_name+'.so')
        units=['mmu_runtime_channel_connected','mmu_runtime_channel_handshake','mmu_runtime_memory',
            'mmu_runtime_channel_ipc','mmu_runtime_environment_pools','mmu_runtime_object_registry',
            'mmu_runtime_sync','mmu_runtime_timer','mmu_runtime_gpio_io','mmu_runtime_memory_release',
            'mmu_runtime_environment_hooks','mmu_runtime_channel_objects']
        build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+
            [str(d/(n+'.c'))for n in units]+['-o',str(library)],capture_output=True,text=True)
        (a.output/('build-'+a.reference_name+'.log')).write_text(build.stdout+build.stderr)
        assert not build.returncode,build.stderr
        lib=C.CDLL(str(library.resolve()));fn=lib.runtime_channel_connected_reference
        fn.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(connected.Result)]
        fn.restype=C.c_int
        observed=connected.c_reference(lib,data);observed['saved_before_comparison']=True
        compressed(observed_path,observed)
    observed=load(observed_path);r=observed['result'];b=r['host']['base']
    assert not observed['errors'],observed['errors']
    assert(observed['status'],b['status'],b['stop'],b['missing'],b['width'])==(
        target['status'],target['status'],target['stop'],target['missing'],target['width']),('strict stop',b,target['stop'])
    actual,wanted=beats(host.nonstack(observed['accesses'])),beats(host.nonstack(target['accesses']))
    if actual!=wanted:
        index=next((j for j,(x,y)in enumerate(zip(actual,wanted))if x!=y),min(len(actual),len(wanted)))
        save(a.output/(NAME+'-'+a.reference_name+'-difference.json'),dict(index=index,
            actual=actual[max(0,index-3):index+8],wanted=wanted[max(0,index-3):index+8],counts=[len(actual),len(wanted)]))
        raise AssertionError(('ordered nonstack',index,len(actual),len(wanted)))
    expected_RAM=host.nonstack_ram(target['ram_overlay'])
    assert expected_RAM==host.nonstack_ram(observed['ram_overlay']),'complete nonstack RAM'
    assert(observed['device_io'],observed['strict'],observed['actions'],observed['daif'])==(
        target['device_io'],target['strict'],target['actions'],target['daif']),'Device/strict/architecture'
    assert b['daif']==target['daif']and bool(b['returned'])==target['returned']
    if target['returned']:assert b['value']==target['value'],('actual return',b['value'],target['value'])
    assert r['reads']==sum(row[0]=='r'for row in observed['accesses'])
    assert r['writes']==sum(row[0]=='w'for row in observed['accesses'])
    initial=unpack(data['ram']);parent=unpack(load(ancestor)['ram']);address=data['sp']+0x48
    assert {a for a in initial if initial[a]!=parent[a]}=={address},'only incoming count8->0 may change'
    assert len(initial)==len(parent)and data['port']==load(ancestor)['port'],'no RAM/Device admission'
    trace=target['trace'];raw_free_pcs=[row[0]for row in trace if row[0]in(0x71ec,0x71f4)]
    assert r['release_calls']==len(raw_free_pcs),('real free calls',r['release_calls'],raw_free_pcs)
    assert not observed['invokes'],'no callee success/return services'
    checks=dict(status='PASS_EMPTY_CHANNEL_HOST_IPC_RELEASE_GPIO'if target['returned']else'PASS_EMPTY_CHANNEL_STRICT_BOUNDARY',
        instructions=target['instructions_retired'],stop=hex(target['stop']),missing=hex(target['missing']),width=target['width'],
        returned=target['returned'],value=target.get('value'),ordered_beats=len(actual),
        reads=sum(row[0]=='r'for row in actual),writes=sum(row[0]=='w'for row in actual),
        complete_nonstack_RAM_bytes=len(expected_RAM),actions=len(target['actions']),daif=hex(target['daif']),
        release_calls=r['release_calls'],raw_release_call_pcs=[hex(pc)for pc in raw_free_pcs],
        channel_table=hex(r['caller']['channel_table']),scratch=hex(r['caller']['scratch']),visited=hex(r['caller']['visited']),
        object_calls=r['object_calls'],Device_transactions=len(target['device_io'].get('transactions',[])),
        source_input=str(input_path),target=str(target_path),C_output=str(observed_path),
        count=0,input_kind='explicit empty-channel7478 ABI; eight-group complete initialization not claimed',
        only_RAM_change=hex(address),producer_words_reexecuted=0,old_ABIs_replayed=0,
        new_hardware_inputs=0,new_RAM_admissions=0,successful_allocator_free_constructor_services=0,native_main_continued=False)
    save(a.output/'checks.json',checks);print(checks)
if __name__=='__main__':main()
