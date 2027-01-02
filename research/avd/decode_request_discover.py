"""Target-only DECODE field writers and caller binding (no execution)."""
from pathlib import Path
import argparse
import json
from community_provider import Image, B


def discover(kernel, output):
    im=Image(kernel);out=Path(output);out.mkdir(parents=True,exist_ok=True)
    ranges=((0x89753d0,0x89757c0),(0x895ec4c,0x895ed74),
            (0x895f6e0,0x895fbb4),(0x89d98ec,0x89d9a98),
            (0x8974c70,0x8974d80),(0x896aa00,0x896ad10),
            (0x896b100,0x896b3b0),(0x8973750,0x89738a0),
            (0x8974d80,0x89753d0),(0x8975be0,0x8975d00),
            (0x8968880,0x8968b00),(0x8975d00,0x8975d80),
            (0x89d9100,0x89d91f0),(0x8976378,0x8976454))
    windows=[dict(start=B+a,end=B+z,words=im.window(a,z)) for a,z in ranges]
    lines=[]
    for w in windows:
        lines.extend(f"{r['pc']-B:08x} {r['mnemonic']:8} {r['operands']}" for r in w['words'])
    # Find all direct callers of the two known request entry/caller functions.
    avd=next(x for x in im.images if any(s['va']<=B+0x89755dc<s['va']+s['file_size'] for s in x['segments']))
    branches=[];writers=[];request_writers=[];session_writers=[]
    im.md.skipdata=True
    for s in avd['segments']:
        if not s['name'].startswith('__TEXT_EXEC'):continue
        for i in im.md.disasm(im.read(s['va'],s['file_size']),s['va']):
            if i.mnemonic in ('bl','b') and (i.operands[0].imm&((1<<64)-1)) in (B+0x89755dc,B+0x895ec4c,B+0x8975078):
                branches.append(dict(pc=i.address,target=i.operands[0].imm&((1<<64)-1)))
            if i.mnemonic.startswith(('str','stp')) and '#0x248]' in i.op_str:
                writers.append(dict(pc=i.address,mnemonic=i.mnemonic,operands=i.op_str))
            if i.mnemonic.startswith(('str','stp')) and any(x in i.op_str for x in ('#0x28]','#0x1c]','#0x20]','#0x24]')):
                request_writers.append(dict(pc=i.address,mnemonic=i.mnemonic,operands=i.op_str))
            if i.mnemonic.startswith(('str','stp')) and '#0x57c]' in i.op_str:
                session_writers.append(dict(pc=i.address,mnemonic=i.mnemonic,operands=i.op_str))
    (out/'discovery.json').write_text(json.dumps(dict(windows=windows,callers=branches,wrapper_field_writers=writers,request_writers=request_writers,session_writers=session_writers),indent=2)+'\n')
    (out/'disassembly.txt').write_text('\n'.join(lines)+'\n')
    (out/'caller-windows.txt').write_text('\n'.join(f"{r['pc']-B:08x} {r['mnemonic']:8} {r['operands']}" for b in branches for r in im.window(b['pc']-B-0x90,b['pc']-B+0x20))+'\n')
    (out/'session-writers.txt').write_text('\n'.join(f"{r['pc']-B:08x} {r['mnemonic']:8} {r['operands']}" for b in session_writers for r in im.window(b['pc']-B-0x70,b['pc']-B+0x24))+'\n')
    print(json.dumps(dict(callers=branches,wrapper_field_writers=writers),indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--kernel',required=True,type=Path);p.add_argument('--output',required=True,type=Path)
    discover(**vars(p.parse_args()))
