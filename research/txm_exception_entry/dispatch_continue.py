"""Resume the saved SVC-delivered Frame/Bus; retain the missing save producer."""
import argparse
import importlib.util
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'txm_sptm_panic'))
from panic_target import B, images, image_read
from projection import RegisterProjection
from receiver_adapter import load_abi, run

spec = importlib.util.spec_from_file_location('receiver_raw_dispatch_oracle', Path(__file__).resolve().parents[1] / 'txm_sptm_panic/check.py')
old = importlib.util.module_from_spec(spec)
spec.loader.exec_module(old)

FIELDS = (
    (0x960, 's3_6_c15_c1_5', 0x60af8, 0x60afc),
    (0x968, 'mdscr_el1', 0x60b14, 0x60b18),
    (0x970, 's3_1_c15_c1_5', 0x60b24, 0x60b28),
    (0x978, 's3_4_c15_c0_4', 0x60b34, 0x60b38),
    (0x980, 'sctlr_el1', 0x60b44, 0x60b48),
)
FIRST_READ = B + 0x619d0


def check(root, source, output):
    saved = json.loads(source.read_text())
    abi, sources = load_abi(root), images(root)
    frame = abi.Frame.from_buffer_copy(bytes.fromhex(saved['final_frame']))
    assert frame.pc == B + 0x619a4
    memory = {int(row['address'],16)+i:byte for row in saved['blocks']
              for i,byte in enumerate(bytes.fromhex(row['bytes']))}
    receipt = json.loads((output/'map/source-receipt.json').read_text())
    code = {int(w[0],16):bytes.fromhex(w[1]) for f in receipt['functions'] for w in f['words']}
    registers = {k:int(v,16) for k,v in saved['register_bank'].items()}
    banks = {0:saved['event']['source_sp'],1:saved['event']['target_sp']}
    cpu = registers['s3_6_c15_c11_1']
    # These bytes were declared A5 by the original LAB fixture. Its recorded
    # accesses contain no execution of the earlier five environment stores.
    assert bytes(memory[cpu+0x960+i] for i in range(40)) == b'\xa5'*40
    assert not any(row[0]=='w' and cpu+0x960 <= row[2] < cpu+0x988 for row in saved['accesses'])
    bus = old.Bus(sources,dict(code),memory)
    arch = RegisterProjection(code,registers,banks,spsel=1)
    other,other_arch = old.Bus(sources,dict(code),memory),RegisterProjection(code,registers,banks,spsel=1)
    other_frame = abi.Frame.from_buffer_copy(bytes(frame))
    before = bytes(frame)
    result = run(bus,arch,frame,FIRST_READ,artifact_root=root,map_directory=output/'map')
    raw = old.Original(other,other_arch,other_frame,FIRST_READ)
    raw.run()
    assert result['reached_boundary'] and raw.failure is None
    assert old.architectural(frame)==old.architectural(other_frame)
    assert bus.memory==other.memory==memory and bus.accesses==other.accesses==[]
    assert arch.registers==other_arch.registers==registers
    assert arch.banks==other_arch.banks==banks and arch.spsel==1
    assert frame.x[8]==cpu+0x410 and frame.x[9]==0xfe and frame.x[10]==cpu+0x960
    pstate = (int(saved['pstate'],16)&~0xf0000000)|(int(frame.nzcv)<<28)
    fields = [dict(address=hex(cpu+off),register=name,read_pc=hex(B+read),save_pc=hex(B+store))
              for off,name,read,store in FIELDS]
    # Bind the precise read and the genuine FE successor from target bytes.
    assert image_read(sources,FIRST_READ,4).hex()=='490140f9'
    assert image_read(sources,B+0x61a04,4).hex()=='68fdff17'
    report = dict(status='PASS',new_cases=1,new_words=11,source_checkpoint=str(source),
        source_frame=before.hex(),frame=bytes(frame).hex(),pc=hex(frame.pc),pstate=hex(pstate),
        register_bank={k:hex(v) for k,v in arch.registers.items()},
        stack_banks={str(k):hex(v) for k,v in arch.banks.items()},spsel=arch.spsel,
        blocks=old.blocks(bus.memory),accesses=bus.accesses,events=arch.events,
        requires='NEED_ACTUAL_PRE_TXM_ENVIRONMENT_SAVE',
        environment_source=dict(status='unproduced',bytes='original declared A5 LAB CPU filler',
            producer_entry=hex(B+0x60ab8),fields=fields),
        actual_fe_successor=hex(B+0x60fa4),
        scope='same restored Frame/RAM and SVC-produced exception bank; actual FE selector only; stopped before consuming unproduced environment fields; LAB hardware boundary retained')
    output.mkdir(parents=True,exist_ok=True)
    (output/'checkpoint.json').write_text(json.dumps(report,indent=2))
    (output/'checks.json').write_text(json.dumps(dict(status='PASS',new_cases=1,new_words=11,
        next_pc=hex(frame.pc),requires=report['requires'],actual_fe_successor=report['actual_fe_successor'],
        same_frame=True,same_memory=True,raw_words_agree=True),indent=2))
    print(json.dumps(dict(status='PASS',new_cases=1,new_words=11,next_pc=hex(frame.pc),requires=report['requires'])))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-root',type=Path,required=True)
    parser.add_argument('--source-checkpoint',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    check(args.artifact_root,args.source_checkpoint,args.output)
