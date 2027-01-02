"""Static target wrapper caller/constructor binding; no target execution."""
import argparse
import json
from pathlib import Path
from community_provider import Image,B


def discover(kernel,output):
    im=Image(kernel);out=Path(output);out.mkdir(parents=True,exist_ok=True)
    functions=(0x8974cc8,0x8974eb8,0x89762e0,0x89755dc,0x899f36c,0x899f3e4)
    avd=next(x for x in im.images if any(s['va']<=B+functions[0]<s['va']+s['file_size']for s in x['segments']))
    calls=[];writes=[];im.md.skipdata=True
    for seg in avd['segments']:
        if seg['name']!='__TEXT_EXEC':continue
        for i in im.md.disasm(im.read(seg['va'],seg['file_size']),seg['va']):
            if i.mnemonic in ('bl','b') and i.operands[0].imm&((1<<64)-1) in [B+x for x in functions]:
                calls.append(dict(pc=i.address,target=i.operands[0].imm&((1<<64)-1)))
            if B+0x8974cc8<=i.address<B+0x8976454 and i.mnemonic.startswith(('str','stp')) and '#8]'in i.op_str:
                writes.append(dict(pc=i.address,mnemonic=i.mnemonic,operands=i.op_str))
    wrapper_slot=im.fixup(B+0x7b582e8+0x10)
    ranges=((0x8974cc8,0x8974eb8),(0x8975d80,0x8976454),(0x899f2d0,0x899f3e0),
            (wrapper_slot['target']-B,wrapper_slot['target']-B+0x208),
            (0x899f3d0,0x899f434),(0x89600a8,0x8960104),
            (0x899aff8,0x899b1b0),(0x89cab48,0x89cac80),
            (0x899aa80,0x899ad50),(0x89caa6c,0x89cab48),
            (0x896bd84,0x896be10),(0x8919120,0x89191a8),(0x85edda0,0x85ede14),
            (0x89755dc,0x89757f4))
    windows=[dict(start=B+a,end=B+z,words=im.window(a,z))for a,z in ranges]
    caller_windows=[dict(start=c['pc']-0x90,words=im.window(c['pc']-B-0x90,c['pc']-B+0x20))for c in calls]
    (out/'discovery.json').write_text(json.dumps(dict(calls=calls,writes=writes,windows=windows,caller_windows=caller_windows,wrapper_slot=wrapper_slot),indent=2)+'\n')
    (out/'literals.json').write_text(json.dumps(dict(wrapper_validation=wrapper_slot,
        literal71676d0=im.read(B+0x71676d0,8).hex(),literal7158900=im.read(B+0x7158900,16).hex(),
        known_free_view7b5bf90=im.read(B+0x7b5bf90,48).hex()),indent=2)+'\n')
    (out/'disassembly.txt').write_text('\n'.join(f"{r['pc']-B:08x} {r['mnemonic']:8} {r['operands']}"for w in windows+caller_windows for r in w['words'])+'\n')
    print(json.dumps(dict(calls=[dict(pc=hex(c['pc']),target=hex(c['target']))for c in calls],writes=writes),indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--kernel',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    discover(**vars(p.parse_args()))
