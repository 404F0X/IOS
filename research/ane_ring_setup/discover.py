"""Capture complete setup caller and the directly called reader reset."""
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
        ins=list(cs.disasm(data,start))
        assert len(ins)*4==len(data)
        return dict(entry=hex(start),end=hex(end),raw=data.hex(),
            words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in ins])
    strings=[]
    for va in (0xB6972,0xB6991,0xB69E3,0xB6A10,0xB6A3B,0xB6A67,0xB6AD4,0xB6B7F):
        strings.append(dict(address=hex(va),text=read_va(raw,image['segments'],va,180).split(b'\0')[0].decode()))
    report=dict(uuid=image['uuid'],setup=window(0x17A9C,0x17F08),
        reader_reset=window(0x26874,0x26984),assertions=strings,
        ABI=dict(x0='manager',x3='setup command',
            command_fields={'0x10':'uint32 endpoint <4','0x14':'unaligned uint64 inbound shared',
                '0x1c':'uint32 inbound total size','0x20':'uint64 outbound shared',
                '0x28':'uint32 outbound total size','0x2c':'unaligned uint64 outbound notification address',
                '0x34':'uint32 outbound notification value','0x38':'uint32 inbound registration id',
                '0x3c':'unaligned uint64 inbound notification address','0x44':'uint32 inbound notification value'}),
        required_initial_state=['manager+endpoint*0x1130+0x2c0 == 0',
            'uint8[manager+endpoint+0x27c] == 0',
            'manager+endpoint*8+0x280 == 0; +0x2a0 == 0'],
        flow=['allocate inbound object (size0xa8) through actual940b4',
            'form inbound constructor arguments from command and manager+0x47e8 init flag',
            'construct and publish inbound ring at17d24; reset reader ring26874',
            'allocate outbound object through actual940b4 and form command-derived arguments',
            'construct and publish outbound ring at17e2c',
            'set uint8[manager+endpoint+0x27c]=1 at17ec8',
            'tail-call accepted1a554(manager,endpoint,1)'],
        parent_boundary='Setup command and manager lifetime remain explicit entry inputs; notification device identity is unbound.')
    output.mkdir(parents=True,exist_ok=True)
    (output/'discovery.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(setup_words=283,reader_reset_words=68,new_words=351,ABI='X0 manager,X3 command')))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--payload',required=True,type=Path)
    p.add_argument('--output',required=True,type=Path)
    a=p.parse_args()
    discover(a.payload,a.output)
