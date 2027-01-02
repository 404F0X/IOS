"""Explicit fresh LAB call ABI for the real pre-TXM saver.

The serialized available register bank can seed a new call, but it cannot
create missing source registers or retroactively change an earlier SVC.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'txm_sptm_panic'))
from panic_target import B, images, image_read
from projection import RegisterProjection
from receiver_adapter import load_abi, run
from dispatch_continue import FIELDS

spec = importlib.util.spec_from_file_location('pre_txm_raw_word_oracle', Path(__file__).resolve().parents[1] / 'txm_sptm_panic/check.py')
old = importlib.util.module_from_spec(spec)
spec.loader.exec_module(old)

ENTRY, ERET = B + 0x60ab8, B + 0x60b60


def save_environment(bus, arch, frame, *, artifact_root, map_directory):
    """x0..x7 are caller-supplied outgoing TXM arguments; CPU/banks are bound.

    Working SP is selected by the actual LDR CPU+428 / MOV SP, not this API.
    The target obtains its TXM return PC from global586e8 and writes 13c0 to
    SPSR_GL1. Five source registers must be present in the supplied bank.
    ERET and the subsequent TXM execution need their own actual context.
    """
    if frame.pc != ENTRY or arch.spsel != 1:
        raise KeyError('NEED_EXPLICIT_PRE_TXM_EL1H_CALL_ABI')
    if set(arch.banks) != {0,1} or 's3_6_c15_c11_1' not in arch.registers:
        raise KeyError('NEED_PRE_TXM_CPU_AND_SP_BANKS')
    result = run(bus, arch, frame, ERET, artifact_root=artifact_root,
                 map_directory=map_directory)
    arch.banks[arch.spsel] = int(frame.sp)
    return result


def check(root, bank_source, output):
    source = json.loads(bank_source.read_text())
    assert source['pc'] == hex(B+0x619d0)
    abi,sources = load_abi(root),images(root)
    # An explicitly NEW pre-TXM function call. This object never replaces or
    # writes into the saved after-SVC checkpoint, which retains its old stop.
    frame = abi.Frame.from_buffer_copy(bytes.fromhex(source['frame']))
    frame.pc,frame.error,frame.detail = ENTRY,0,0
    memory = {int(row['address'],16)+k:byte for row in source['blocks']
              for k,byte in enumerate(bytes.fromhex(row['bytes']))}
    registers = {k:int(v,16) for k,v in source['register_bank'].items()}
    banks = {int(k):int(v,16) for k,v in source['stack_banks'].items()}
    cpu = registers['s3_6_c15_c11_1']
    receipt = json.loads((output/'map/source-receipt.json').read_text())
    code = {int(w[0],16):bytes.fromhex(w[1]) for f in receipt['functions'] for w in f['words']}
    arch = RegisterProjection(code,registers,banks,spsel=source['spsel'])
    bus = old.Bus(sources,dict(code),memory)
    other,other_arch = old.Bus(sources,dict(code),memory),RegisterProjection(code,registers,banks,spsel=source['spsel'])
    other_frame = abi.Frame.from_buffer_copy(bytes(frame))
    entry_frame = bytes(frame)
    result = save_environment(bus,arch,frame,artifact_root=root,map_directory=output/'map')
    oracle = old.Original(other,other_arch,other_frame,ERET)
    # This new prefix reads a file-backed global outside its executable page.
    # The shared raw-word oracle maps guest RAM/code; expose this one image
    # page so its ordinary read hook can obtain the actual target bytes.
    oracle.u.mem_map((B+0x586e8)&~0xfff,0x1000)
    oracle.run()
    assert frame.pc == B+0x60af8 and frame.error == 3
    assert oracle.failure[0:2] == ['architecture',B+0x60af8]
    assert old.architectural(frame)==old.architectural(other_frame)
    assert bus.memory==other.memory==memory and bus.accesses==other.accesses
    assert arch.registers==other_arch.registers and arch.events==other_arch.events
    assert not any(row[0]=='w' for row in bus.accesses)
    assert frame.x[10] == cpu+0x960
    assert arch.registers['s3_6_c15_c10_3']==0x13c0
    assert arch.registers['s3_6_c15_c10_6']==0
    missing = [dict(register=name,read_pc=hex(B+read),save_pc=hex(B+store),
                    destination=hex(cpu+off),instruction=image_read(sources,B+read,4).hex())
               for off,name,read,store in FIELDS if name not in registers]
    report = dict(status='PASS',new_cases=1,words=42,
        lifecycle='NEW explicit LAB pre-TXM call; no post-exception backfill',
        bank_source=str(bank_source),entry_frame=entry_frame.hex(),frame=bytes(frame).hex(),
        pc=hex(frame.pc),result=result,oracle_stop=oracle.failure,
        source_pstate=source['pstate'],spsel=arch.spsel,
        stack_banks={str(k):hex(v) for k,v in arch.banks.items()},
        register_bank={k:hex(v) for k,v in arch.registers.items()},
        required_source_registers=missing,
        txm_entry_pointer=dict(address=hex(B+0x586e8),value=hex(arch.registers['s3_6_c15_c10_6']),
            source='actual unmodified file-backed global; runtime publisher not supplied'),
        requires='NEED_PRE_TXM_SOURCE_REGISTER_s3_6_c15_c1_5',
        blocks=old.blocks(bus.memory),accesses=bus.accesses,events=arch.events,
        environment_writes=0,eret_executed=False,txm_svc_executed=False,
        scope='current available serialized LAB bank; actual saver reads stop at first missing source register; CPU+960..987 untouched; earlier SVC/FE checkpoint retained')
    output.mkdir(parents=True,exist_ok=True)
    (output/'checkpoint.json').write_text(json.dumps(report,indent=2))
    (output/'checks.json').write_text(json.dumps(dict(status='PASS',new_cases=1,words=42,
        pc=report['pc'],requires=report['requires'],environment_writes=0,
        missing_registers=[x['register'] for x in missing],txm_entry_pointer='0x0'),indent=2))
    print(json.dumps(dict(status='PASS',new_cases=1,next_pc=report['pc'],requires=report['requires'])))


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-root',type=Path,required=True)
    parser.add_argument('--bank-source',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    check(args.artifact_root,args.bank_source,args.output)
