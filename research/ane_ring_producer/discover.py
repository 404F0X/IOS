"""Capture exact ring-field producer, constructor ABI and upstream command loads."""
import argparse
import json
from pathlib import Path
import sys

import capstone

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ane'))
from ane_inspect import macho
from ipc_buffer_validation import read_va


def discover(payload,output):
    raw=payload.read_bytes()
    image=macho(raw)
    assert image['uuid']==['ccdf9835-1b7b-3e14-b2f9-a57ed24f0167']
    cs=capstone.Cs(capstone.CS_ARCH_ARM64,0)
    def window(start,end):
        data=read_va(raw,image['segments'],start,end-start)
        instructions=list(cs.disasm(data,start))
        assert len(instructions)*4==len(data)
        return dict(entry=hex(start),end=hex(end),raw=data.hex(),
            words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in instructions])
    result=dict(uuid=image['uuid'],constructor=window(0x25E50,0x26110),
        argument_forwarder=window(0x261A4,0x261C8),
        outbound_command_arguments=window(0x17DD8,0x17E30),
        base_constructor_entry=window(0x323C4,0x32414),
        allocation_wrapper=window(0x940B4,0x94138),
        fields={'writer+0x40':'constructor X3, moved to X21 at 25e7c; stored at 25eb4',
            'writer+0x98':'uint64[constructor entry SP+0], loaded via FP+0x10 at 25eac; second STP operand at 25ec8',
            'writer+0xa0':'uint32[constructor entry SP+8], loaded via FP+0x18 at 25ea4; stored at 25ecc'},
        nearest_outbound_caller=dict(command='X20',manager='X19',
            shared='uint64[command+0x20] -> constructor X3',
            total_size='uint32[command+0x28] -> constructor W4',
            notification_address='uint64[command+0x2c] -> entry SP+0',
            notification_value='uint32[command+0x34] -> entry SP+8',
            initialize_header='uint8[X21] -> entry SP+0xc',
            publication='17e2c writes constructed pointer to manager+uint32[command+0x10]*8+0x2a0'),
        pre_field_dependency='25e80 BL323c4; base constructor calls allocation wrapper940b4 at323fc before return. No service return supplied.',
        device_binding='Address from external command field is not a device identity. No real MMIO identity established.')
    output.mkdir(parents=True,exist_ok=True)
    (output/'discovery.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(constructor='0x25e50..0x26110',
        producer_stores=['0x25eb4','0x25ec8','0x25ecc'],
        external_input_fields=['command+0x20','command+0x28','command+0x2c','command+0x34'])))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--payload',required=True,type=Path)
    p.add_argument('--output',required=True,type=Path)
    a=p.parse_args()
    discover(a.payload,a.output)
