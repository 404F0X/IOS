"""Save the direct target initializers and the next scheduler-selection boundary."""
import argparse
import json
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM


def discover(payload, output):
    raw=payload.read_bytes()
    cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    result=[]
    for name,start,end in (('stack_initializer',0x94944,0x94968),
                           ('vbar_initializer',0x949FC,0x94A0C),
                           ('next_selector',0x947EC,0x948F8)):
        data=raw[start+0x4000:end+0x4000]
        result.append(dict(name=name,entry=hex(start),end=hex(end),raw=data.hex(),
            words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in cs.disasm(data,start)]))
    report=dict(target='ANE ccdf9835-1b7b-3e14-b2f9-a57ed24f0167',windows=result,
        stack_size_literal=dict(va='0xb0174',raw=raw[0xB4174:0xB4178].hex(),value='0x1000'),
        next_selector_fields=dict(ready_mask='uint64[0x50a5a8]',
            priority_heads='0x50a5b8 + (63-clz(ready_mask))*0x10',
            next_thread='uint64[priority_head]',saved_context='uint64[next_thread+0x48]',
            current_thread='0xd9e28',context_write='948ac MSR TPIDRRO_EL0,X21',
            dependencies=['968a4 critical-section lock','a52a8 interrupt accounting service']),
        scope='Selector bytes are evidence for the next boundary, not executed in this case.')
    output.mkdir(parents=True,exist_ok=True)
    (output/'discovery.json').write_text(json.dumps(report,indent=2)+'\n')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--payload',required=True,type=Path)
    p.add_argument('--output',required=True,type=Path)
    a=p.parse_args()
    discover(a.payload,a.output)
