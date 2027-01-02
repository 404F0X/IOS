"""One new target-selector case; runtime HW fields are explicit, not device observations."""
import argparse
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ane'))
from check_handler import Memory,NoArchitecture
import handler_adapter
import adapter


def check(artifact_root,map_directory,output):
    bus=Memory((artifact_root/'runs/2026-12-09-ane/payload.bin').read_bytes())
    obj,driver,stack,endpoint=0x200000,0x220000,0x300000,1
    destination=obj+endpoint*0x48+0x1B8
    fields=[(obj+0x220,'<Q',driver),(driver+0xE118,'<I',0xE0),
            (driver+0x15C,'<I',0x200)]
    for address,fmt,value in fields:
        bus.put(address,struct.pack(fmt,value))
    bus.put(destination,bytes([0xAA])*8)
    frame=handler_adapter.load_abi(artifact_root).Frame()
    frame.pc,frame.sp=0xFFFFFE0008F05A40,stack
    # Exact local ABI at selector-region entry; no final address supplied.
    frame.x[19],frame.x[8],frame.x[25],frame.x[26]=obj,endpoint,0x48,0xE118
    stop=adapter.run(bus,NoArchitecture(),frame,artifact_root=artifact_root,
        map_directory=map_directory,boundary=0xFFFFFE0008F05B84)
    assert frame.error==0 and frame.pc==0xFFFFFE0008F05B84,(stop,hex(frame.pc),frame.error)
    value=int.from_bytes(bytes(bus.bytes[destination+n] for n in range(8)),'little')
    assert value==0x401660000
    expected=[('r',0xFFFFFE0008F05A40,obj+0x220,8,'0000220000000000'),
        ('r',0xFFFFFE0008F05A48,driver+0xE118,4,'e0000000'),
        ('r',0xFFFFFE0008F05AB0,driver+0x15C,4,'00020000'),
        ('w',0xFFFFFE0008F05B80,destination,8,'0000660104000000')]
    assert bus.accesses==expected,bus.accesses
    report=dict(status='PASS',cases=1,scope='81-word AP selector region inside IPC_initEndPoint',
        entry='0xfffffe0008f05a40',end='0xfffffe0008f05b84',new_instructions=81,
        explicit_inputs=dict(object=hex(obj),driver=hex(driver),endpoint=endpoint,
            hardware_type='0xe0',sub_type='0x200',stride='0x48',hardware_type_offset='0xe118',
            provenance='Finite synthetic AP object/runtime selector fields; no binding to running T8132 hardware is asserted.'),
        actual_output=dict(address=hex(destination),value=hex(value),
            source='Target branch and MOV/MOVK/STR instructions at8f05abc/8f05b78/8f05b80'),
        accesses=bus.accesses,stop=dict(pc=hex(frame.pc),error=int(frame.error),
            meaning='End of complete address-selection region, before logging and later notification-value store'),
        remaining='AP SET2 opcode0x2a/length0x30 to legacy firmware setup dispatch2/length>=0x48 conversion; actual HWType/subtype producer and device identity. No notification address access was performed.')
    output.mkdir(parents=True,exist_ok=True)
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(status='PASS',cases=1,selected=hex(value),
        stop=hex(frame.pc),runtime_hardware_binding='unresolved')))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--artifact-root',required=True,type=Path)
    p.add_argument('--map-directory',required=True,type=Path)
    p.add_argument('--output',required=True,type=Path)
    a=p.parse_args()
    check(a.artifact_root,a.map_directory,a.output)
