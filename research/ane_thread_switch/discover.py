"""Record only the nearest known manager-worker/thread producers from target bytes."""
import argparse
import json
from pathlib import Path
import sys
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ane'))
from ane_inspect import macho
from ipc_buffer_validation import read_va


RANGES = (
    ('manager worker factory call and publication',0x23A94,0x23AC8),
    ('factory priority and argument conversion',0x3837C,0x383A0),
    ('worker wrapper / thread constructor and publication',0x385F0,0x38658),
    ('thread constructor ABI and first allocation',0x9B224,0x9B2A0),
    ('thread fields / accounting / saved-context initialization',0x9B330,0x9B3CC),
    ('thread constructor ready publication',0x9B530,0x9B544),
    ('actual ready-list producer',0x9B66C,0x9B6B4),
    ('thread initial trampoline',0x9C254,0x9C26C),
    ('worker wrapper event setup and manager callback',0x38738,0x387EC),
    ('manager worker callback entry',0x23C84,0x23CD0),
    ('timer virtual method and target vtable call veneer',0x94644,0x94660),
)


def discover(payload,output):
    raw=payload.read_bytes()
    parsed=macho(raw)
    cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    records=[]
    for label,start,end in RANGES:
        decoded=list(cs.disasm(read_va(raw,parsed['segments'],start,end-start),start))
        assert len(decoded)*4==end-start
        records.append(dict(label=label,start=hex(start),end=hex(end),
            role='Static evidence; not a claim that this whole producer was executed.',
            words=[dict(pc=hex(i.address),word=hex(int.from_bytes(i.bytes,'little')),
                        mnemonic=i.mnemonic,operands=i.op_str) for i in decoded]))
    report=dict(uuid=parsed['uuid'],ranges=records,
        manager_chain=[
            '23abc calls38268: X1=manager+18, X2=sign_extend32[manager+90], X3=caller X20, X4=23c84, X5=manager, W6=1; X0 comes from caller X24 dereference.',
            '3837c rearranges parameters: X4=oldX3*4 stack bytes; X3=0; X5=23c84; X6=manager; X7=1, then383a0.',
            '385f0..38640 sets thread entry X1=38738 and X2=wrapper; BL9b224. 3864c publishes actual returned thread pointer in wrapper+48; 23ac0 publishes wrapper in manager+108.',
            '9b224 first mandatory allocation is9f6f4(X0=8,X1=b0), then zeroes b0 bytes and allocates348-byte saved context; no return is injected in the new cases.',
            '9b384 writes context X0/X1 from constructor X2/X1; 9b3bc writes SPSR; 9b3c0 writes SP and ELR9c254. 9c25c BLR X1 enters38738, whose final BR[wrapper+58] reaches manager callback23c84.',
            '9b530 checks new thread+2a==0, then9b540 calls9b66c(thread,priority); ready producer updates links,mask,count.',
        ],
        timer=dict(object='0xd9d08',vptr='0xcdaa0',slot='0x18',target='0x94644',
            result='CNTPCT_EL0 + (timer.byte5c != 0 ? -timer.qword38 : timer.qword38)'),
        next_worker_input='Actual constructor invocation/heap, wrapper object, stack and context for this manager worker; current checkpoint has blocked sender and ready_mask0 only.')
    output.mkdir(parents=True,exist_ok=True)
    (output/'producer-evidence.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(status='recorded',ranges=len(records),worker_thread_constructor='0x9b224',first_allocation='0x9f6f4')))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--payload',required=True,type=Path)
    p.add_argument('--output',required=True,type=Path)
    a=p.parse_args()
    discover(a.payload,a.output)
