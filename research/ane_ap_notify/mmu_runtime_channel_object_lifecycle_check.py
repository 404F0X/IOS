"""Only the new same-Bus11898 channel-object lifecycle continuation."""
from __future__ import annotations
import argparse,ctypes as C,subprocess,types
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
import mmu_runtime_channel_ipc_check as ipc
from mmu_runtime_channel_objects_check import from_target
from mmu_runtime_callbacks_check import image,load,save
from mmu_runtime_device_mapper_check import U,Bus,compressed
from mmu_runtime_environment_check import Invoke
from mmu_runtime_timer_check import unpack
from mmu_runtime_thread_svc_check import number,beats

WINDOWS=((0x3751c,0x37578),(0x11840,0x11a50),(0x11ba4,0x11f2c),
         (0x6aac,0x6b78),(0x3c058,0x3c130),(0x5524,0x5674),(0x12408,0x12430))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parent-target',type=Path,required=True)
    p.add_argument('--parent-source',type=Path,required=True)
    p.add_argument('--output',type=Path,default=Path('../../ane-channel-object-lifecycle'))
    p.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    p.add_argument('--cached-reference',action='store_true')
    p.add_argument('--targets-only',action='store_true')
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True)
    source_path=a.output/'source.json';input_path=a.output/'input.json.gz';target_path=a.output/'target.json.gz'
    if not input_path.exists():
        parent=load(a.parent_target);assert number(parent['frame']['pc'])==0x11898
        ram=unpack(parent['ram_overlay']);sp=number(parent['frame']['sp'])
        ret=int.from_bytes(bytes(ram[sp+0x68+i]for i in range(8)),'little')
        assert ret==0x6f80,('actual saved6AAC return',hex(ret))
        data=from_target(parent,0x11898,ret)
        data['origin']='literal first11898 Frame/RAM after same-Bus ordered real Resource/Semaphore/Signal producers; no pool or callback values added'
        compressed(input_path,data)
        raw=a.payload.read_bytes();segments,_=image(raw)
        words={r[0]:r for r in load(a.parent_source)['words']}
        for lo,hi in WINDOWS:
            segment=next(s for s in segments if s[1]<=lo and hi<=s[1]+s[3]);offset=segment[2]+lo-segment[1]
            for i in Cs(CS_ARCH_ARM64,CS_MODE_ARM).disasm(raw[offset:offset+hi-lo],lo):
                row=[i.address,i.bytes.hex(),i.mnemonic,i.op_str]
                if i.address in words:assert words[i.address][1]==row[1]
                words[i.address]=row
        save(source_path,dict(words=sorted(words.values()),windows=WINDOWS,
            parent_target=str(a.parent_target),parent_source=str(a.parent_source),
            entry='11898',caller_return=hex(ret),pool_outputs_imported_from_other_Bus=False,
            private_stack_scope='saved priority at original SP+10; other private scratch/spills excluded from function ABI'))
        save(a.output/'experiment.json',dict(
            hypothesis='real preexisting pool inventories let the saved11898 consumer execute its three Semaphore dequeues and actual counted Signal reservation, then derived row construction',
            expected='real base-return and derived vptr/callback writes; stop exactly at the next missing producer instead of supplying an allocator/method success',
            old_cases_replayed=0,new_pool_fixtures=0,callee_success_services=0,native_main_continued=False))
    source=load(source_path);data=load(input_path)
    if not target_path.exists():
        assert not a.cached_reference
        code={pc:bytes.fromhex(word)for pc,word,_,_ in source['words']}
        ins={pc:(m,o)for pc,_,m,o in source['words']}
        compressed(target_path,ipc.original(code,ins,data))
    target=load(target_path)
    if a.targets_only:
        print(dict(words=target['instructions_retired'],stop=hex(target['stop']),missing=hex(target['missing'])));return
    reference_path=a.output/'C.json.gz'
    if not a.cached_reference:
        directory=Path(__file__).parent;library=a.output/'reference.so'
        units=['mmu_runtime_channel_objects','mmu_runtime_environment_pools',
               'mmu_runtime_object_registry','mmu_runtime_memory','mmu_runtime_sync','mmu_runtime_timer']
        command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[
            str(directory/(n+'.c'))for n in units]+['-o',str(library)]
        build=subprocess.run(command,text=True,capture_output=True)
        (a.output/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
        if not reference_path.exists():
            lib=C.CDLL(str(library.resolve()));fn=lib.runtime_channel_objects_reference
            fn.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(ipc.Result)]
            fn.restype=C.c_int
            compressed(reference_path,ipc.c_reference(types.SimpleNamespace(runtime_channel_ipc_reference=fn),data))
    observed=load(reference_path);r=observed['result'];assert not observed['errors'],observed['errors']
    assert(r['status'],r['stop'],r['missing'],r['width'])==(target['status'],target['stop'],target['missing'],target['width']),(r,target['stop'])
    actual,wanted=beats(ipc.nonstack(observed['accesses'])),beats(ipc.nonstack(target['accesses']))
    if actual!=wanted:
        i=next((i for i,(x,y)in enumerate(zip(actual,wanted))if x!=y),min(len(actual),len(wanted)))
        save(a.output/'difference.json',dict(index=i,actual=actual[max(0,i-3):i+8],wanted=wanted[max(0,i-3):i+8],counts=[len(actual),len(wanted)]))
        raise AssertionError(('ordered nonstack',i,len(actual),len(wanted)))
    assert ipc.nonstack_ram(observed['ram_overlay'])==ipc.nonstack_ram(target['ram_overlay']),'all declared nonstack RAM'
    assert(observed['strict'],observed['device_io'],observed['actions'],observed['daif'])==(target['strict'],target['device_io'],target['actions'],target['daif'])
    assert r['daif']==target['daif']and bool(r['returned'])==target['returned']
    if target['returned']:assert r['value']==target['value']
    if target['status']==4:
        pending=r['pending'];assert pending['target']==target['stop']
        for j,value in enumerate(pending['arguments']):
            if pending['defined_argument_mask']&(1<<j):assert value==number(target['frame']['x'][j]),('argument',j)
    save(a.output/'checks.json',dict(status='PASS_CHANNEL_OBJECT_LIFECYCLE',
        new_original_words=target['instructions_retired'],stop=hex(r['stop']),missing=hex(r['missing']),
        returned=bool(r['returned']),ordered_nonstack_beats=len(actual),
        all_nonstack_RAM_bytes=len(ipc.nonstack_ram(target['ram_overlay'])),
        real_allocations=r['allocations'],callee_success_services=0,new_pool_fixtures=0,old_cases_replayed=0,
        private_stack_and_full_Frame='raw original execution retained; C function ABI excludes private spills/scratch'))
    print(load(a.output/'checks.json'))

if __name__=='__main__':main()
