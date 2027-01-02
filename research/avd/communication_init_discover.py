"""Static remaining communication initialization/allocation bindings."""
from pathlib import Path
import argparse
import json
from community_provider import Image,B


def discover(kernel,output):
    im=Image(kernel);out=Path(output);out.mkdir(parents=True,exist_ok=True)
    ranges=((0x85ed500,0x85ed5b0),(0x89d9150,0x89d92b0),
            (0x896cbd4,0x896cf80),(0x8919440,0x891946c),
            (0x896471c,0x8964754),(0x8965fd0,0x8966004))
    windows=[dict(start=B+a,end=B+z,words=im.window(a,z))for a,z in ranges]
    (out/'discovery.json').write_text(json.dumps(dict(windows=windows),indent=2)+'\n')
    (out/'disassembly.txt').write_text('\n'.join(f"{r['pc']-B:08x} {r['mnemonic']:8} {r['operands']}"for w in windows for r in w['words'])+'\n')
    print('\n'.join(f"{r['pc']-B:08x} {r['mnemonic']:8} {r['operands']}"for w in windows[:3]for r in w['words']))


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--kernel',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    discover(**vars(p.parse_args()))
