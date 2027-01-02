"""Execute remaining T8132 config stores on an explicit service-return branch."""
import argparse
import ctypes as C
import inspect
import json
import os
from pathlib import Path
import subprocess
import sys

SENDER = Path(__file__).resolve().parents[1]/'ane_sender'
sys.path.insert(0, str(SENDER))
import mapper_association as association
import program_variant as variant
from target_task import pack_overlay

B = variant.B
TABLE, MATCHING_DICTIONARY_HANDLE = 0x6b100000, 0x6b101000
NAME_MATCHING, FINISH = B+0x861f9f4, B+0x8eb2ff0
LEGACY_STAGE_LABELS = {
    'matching dictionary return ABI -> config field writers and actual strlcpy':
        ('OSString return ABI -> config field writers and actual strlcpy',),
}


def build(kernel, payload, artifact_root, base_map, output):
    sys.path.insert(0, str(SENDER.parent/'recovery'))
    from rebind_21g93 import KC
    from capstone import Cs, CS_ARCH_ARM64
    from program_variant_build import build as core
    image, decoder = KC(kernel), Cs(CS_ARCH_ARM64, 0)
    windows = [(B+0x8eb2200,B+0x8eb2328), (B+0x8eb2828,B+0x8eb2834),
               (B+0x8eb29cc,B+0x8eb29f4), (B+0x8eb2fe8,B+0x8eb2ff4),
               (association.GATE,association.GATE+8)]
    # Reuse only the prior exact code boundaries, never that branch's RAM.
    reference = output.parent/'typed-startup-log-runtime/map/source-receipt.json'
    receipt = json.loads(reference.read_text())
    for function in receipt['functions']:
        entry = int(function['entry'],16)
        if entry in (B+0x8125fcc,B+0x7fc68c0,B+0x7fc0a50):
            windows.append((entry,entry+len(function['words'])*4))
    assert len(windows) == 8
    words = []
    for start,end in windows:
        for pc in range(start,end,4):
            raw, section = image.word(pc)
            assert section is not None
            insn = next(decoder.disasm(raw,pc))
            words.append([hex(pc),raw.hex(),insn.mnemonic,insn.op_str])
    source = dict(words=words, service_ABIs=[
        dict(kind='fresh-zero-allocation-return', type_view=hex(B+0x7c2efc0),
             bytes=96, address=hex(TABLE), flags='Z_WAITOK | Z_ZERO; retained wrapper flags1f1004'),
        dict(kind='matching dictionary factory return at target 861f9f4',
             API='IOService::nameMatching(const char*, OSDictionary*)',
             handle=hex(MATCHING_DICTIONARY_HANDLE),object_body_supplied=False)],
        prior_reference='typed-startup-log-runtime/map/source-receipt.json code boundaries only',
        native_allocator_completed=False, native_matching_dictionary_constructed=False)
    (output/'source.json').write_text(json.dumps(source,indent=2)+'\n')
    core(payload,artifact_root,base_map,output/'source.json',output/'map',windows=windows)


def original(bus, arch, before, ram, after, expected, accesses):
    # Reuse the existing ordinary-instruction UC checker. The only added PAuth
    # operation is strlcpy's real RETAB, with the same retained software key.
    source = inspect.getsource(variant.original_check)
    old = """            if operation != 'pacibsp':
                raise AssertionError(('unexpected new architecture operation', hex(pc), operation))
            value = arch.operation(pc, word, machine.reg_read(A.UC_ARM64_REG_X30), machine.reg_read(A.UC_ARM64_REG_SP))
            machine.reg_write(A.UC_ARM64_REG_X30, value)
            machine.reg_write(A.UC_ARM64_REG_PC, pc + 4)"""
    new = """            if operation not in ('pacibsp', 'retab'):
                raise AssertionError(('unexpected new architecture operation', hex(pc), operation))
            value = arch.operation(pc, word, machine.reg_read(A.UC_ARM64_REG_X30), machine.reg_read(A.UC_ARM64_REG_SP))
            if operation == 'pacibsp':
                machine.reg_write(A.UC_ARM64_REG_X30, value)
                machine.reg_write(A.UC_ARM64_REG_PC, pc + 4)
            else:
                machine.reg_write(A.UC_ARM64_REG_PC, value)"""
    assert old in source
    namespace = dict(variant.original_check.__globals__)
    exec(compile(source.replace(old,new),__file__+':Unicorn-RETAB', 'exec'),namespace)
    return namespace['original_check'](bus,arch,before,ram,after,expected,accesses)


def run(kernel, payload, artifact_root, q, output):
    from initializer_got_runtime import run_maps, load_frame
    from initializer_registry_thread import frame_json
    output.mkdir(parents=True,exist_ok=True)
    assert not (output/'checks.json').exists(), 'completed new-input result exists'
    base = q/'ane-target-task/dma-map'
    build(kernel,payload,artifact_root,base,output)
    dma, config, allocator, bus, abi, arch, maps, dma_frame, driver = association.restore(
        kernel,payload,artifact_root,q/'ane-target-task/dma-checkpoint.json',
        q/'ane-program-variant/allocator/checkpoint.json',output/'map')
    receipt=json.loads((output/'map/source-receipt.json').read_text())
    sites = {int(w[0],16):(int.from_bytes(bytes.fromhex(w[1]),'little'),w[2])
             for f in receipt['functions'] for w in f['words'] if w[2] in ('pacibsp','retab')}
    arch.format_sites.update(sites)
    before_ABI = dict(bus.bytes)
    assert all(TABLE+n not in bus.bytes for n in range(96))
    bus.put(TABLE,bytes(96))
    frame = load_frame(abi,config)
    assert frame.pc == B+0x85ed560 and frame.x[30] == B+0x8eb2200
    frame.pc,frame.x[0],frame.error,frame.detail = frame.x[30],TABLE,0,0
    stages = []
    prior_stages = json.loads((output/'stages.json').read_text()) if (output/'stages.json').exists() else []
    def unpack(rows):
        return {int(row['address'],16)+i:value for row in rows
                for i,value in enumerate(bytes.fromhex(row['data']))}
    def capture():
        return dict(frame_json(frame),error=int(frame.error),detail=hex(frame.detail))
    def stage(label,boundary=None):
        nonlocal frame
        labels=(label,*LEGACY_STAGE_LABELS.get(label,()))
        saved=next((row for row in prior_stages if row['label'] in labels),None)
        if saved is None and (output/'last-target.json').exists():
            pending=json.loads((output/'last-target.json').read_text())
            if pending['label'] in labels:
                saved=pending
        if saved is None:
            print(label+': executing new target input',flush=True)
            before,ram=capture(),dict(bus.bytes)
            bus.accesses=[]
            result=run_maps(bus,arch,frame,abi,maps,boundary=boundary)
            after,accesses=capture(),list(bus.accesses)
            saved=dict(label=label,initial_frame=before,final_frame=after,
                initial_RAM=pack_overlay({},ram),final_RAM=pack_overlay({},bus.bytes),
                result=result,accesses=accesses,architecture=json.loads(json.dumps(arch.report())))
            (output/'last-target.json').write_text(json.dumps(saved,indent=2)+'\n')
        else:
            if 'error' not in saved['final_frame']:
                error=saved['result']['visits'][-1]['error']
                detail=0
                if error==1:
                    fault=saved['accesses'][-1]
                    assert fault[0]=='fault' and hex(fault[1])==saved['final_frame']['pc']
                    detail=fault[2]
                elif error==2:
                    detail=int(saved['final_frame']['pc'],16)
                else:
                    assert error==0
                saved['final_frame'].update(error=error,detail=hex(detail))
            frame=load_frame(abi,{'frame':saved['final_frame']})
            frame.error=saved['final_frame']['error']
            frame.detail=int(saved['final_frame']['detail'],16)
            bus.bytes=unpack(saved['final_RAM'])
            before,ram=saved['initial_frame'],unpack(saved['initial_RAM'])
            after,accesses=saved['final_frame'],saved['accesses']
            bus.accesses=accesses
            arch.events[:]=saved.get('architecture',{}).get('events',[])
        if 'oracle' not in saved:
            print(label+': checking saved target result at '+after['pc'],flush=True)
            saved['oracle']=original(bus,arch,before,ram,after,dict(bus.bytes),accesses)
        stages.append(saved)
        (output/'stages.json').write_text(json.dumps(stages,indent=2)+'\n')
    stage('fresh allocation ABI -> actual sensor table production',NAME_MATCHING)
    assert frame.pc == NAME_MATCHING
    matching_name_argument = int(frame.x[0])
    frame.pc,frame.x[0],frame.error,frame.detail=frame.x[30],MATCHING_DICTIONARY_HANDLE,0,0
    stage('matching dictionary return ABI -> config field writers and actual strlcpy')
    assert frame.pc == FINISH and frame.error == 1 and frame.detail == driver
    assert bus.bytes[driver+0x11c] == 1
    get = lambda address,size: bytes(bus.bytes[address+n] for n in range(size))
    # Independent C covers table/driver persistent state, including target
    # read-only constants and the copied device name; no native object ABI.
    def literal(address,size):
        view=next(image for parsed,image in bus.views if any(
            segment['va']<=address and address+size<=segment['va']+segment['file_size']
            for segment in parsed['segments']))
        return bytes(view.raw_byte(address+n) for n in range(size))
    constants = literal(B+0x73267e0,16)+literal(B+0x73267f0,16)+literal(B+0x7326800,16)+literal(B+0x73265f8,8)
    name = literal(B+0x731d483,16).split(b'\0',1)[0]
    driver_before = bytes(before_ABI.get(driver+n,0xcc) for n in range(0xe128))
    driver_C = C.create_string_buffer(driver_before,len(driver_before))
    table_C = C.create_string_buffer(96)
    c_path=output/'readable-C.json'
    if c_path.exists() and json.loads(c_path.read_text()).get('coverage_version')==2:
        c_result=json.loads(c_path.read_text())
        assert c_result['status']=='PASS' and c_result['table']==get(TABLE,96).hex()
    else:
        library = output/'config_finish.so'
        subprocess.run(['gcc','-shared','-fPIC','-O2',str(Path(__file__).with_suffix('.c')),'-o',str(library)],check=True)
        function=C.CDLL(str(library)).ane_config_finish
        function.argtypes=[C.c_void_p,C.c_void_p,C.c_uint64,C.c_uint64,C.c_void_p,C.c_char_p]
        assert function(driver_C,table_C,TABLE,MATCHING_DICTIONARY_HANDLE,constants,name) == 1
        assert table_C.raw == get(TABLE,96)
        expected=bytes(bus.bytes.get(driver+n,0xcc) for n in range(0xe128))
        assert driver_C.raw == expected
        c_result=dict(status='PASS',table=get(TABLE,96).hex(),driver_written_bytes_equal=True,
            coverage_version=2,represented_driver_window=0xe128,
            unowned_bytes='CC sentinel in comparison only; never supplied to target reads')
        c_path.write_text(json.dumps(c_result,indent=2)+'\n')
    check=dict(status='PASS',new_original_instructions=sum(s['oracle']['instructions'] for s in stages),
        functional_service_ABI=True,native_configuration_complete=False,
        native_allocator_completed=False,original_DMA_and_allocator_Frames_retained=True,
        table=hex(TABLE),table_bytes=get(TABLE,96).hex(),secondary_mapper_gate=1,
        matching_name_argument=hex(matching_name_argument),
        matching_factory_API='IOService::nameMatching(const char*, OSDictionary*)',
        matching_dictionary_handle=hex(MATCHING_DICTIONARY_HANDLE),copied_device_name=name.decode(),
        stop=hex(frame.pc),required=dict(address=hex(frame.detail),bytes=8,role='actual driver vptr for next registry virtual call'),
        readable_C='complete96B table and all target-written driver bytes',old_cases_reexecuted=0)
    (output/'checkpoint.json').write_text(json.dumps(dict(schema=1,frame=capture(),
        ram_overlay=pack_overlay({},bus.bytes),architecture=arch.report(),
        source_DMA=os.path.relpath(q/'ane-target-task/dma-checkpoint.json',output),
        pending_native_allocator=allocator,pending_native_configuration=config['frame'],
        pending_DMA_frame=frame_json(dma_frame),new_ABI=json.loads((output/'source.json').read_text())['service_ABIs'],
        check=check),indent=2)+'\n')
    (output/'checks.json').write_text(json.dumps(check,indent=2)+'\n')
    print(json.dumps(check,indent=2))


if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('kernel','payload','artifact-root','q','output'):
        p.add_argument('--'+name,type=Path,required=True)
    run(**vars(p.parse_args()))
