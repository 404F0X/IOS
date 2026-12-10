"""Core-only target IOSurface/import/DMA producers; no copied checkpoint or VM map."""
import argparse,inspect,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ane_worker'))
import build as builder

B=0xFFFFFE0000000000
ENTRIES={B+v for v in (0x8F03F54,0x8EA7A60,0x8EA7B0C,0xA182EC4,0xA182F80,0xA1739E4,
    0x84197D8,0x841A514,0x8656AF0,0x8653970,0x8656DC0)}

def build(payload,artifact_root,base_directory,discovery,output):
    receipt=json.loads(discovery.read_text());functions=[f for f in receipt['functions'] if int(f['entry'],16) in ENTRIES and int(f['entry'],16)!=B+0x841A514]
    windows=[(int(f['entry'],16),int(f['end'],16)) for f in functions]+[(B+0x8F0656C,B+0x8F06588),
        (B+0x841A514,B+0x841A554),(B+0x841ABE8,B+0x841AC08)]
    words={int(w[0],16):bytes.fromhex(w[1]) for f in receipt['functions'] for w in f['words']}
    def read(raw,segments,address,size):return b''.join(words[a] for a in range(address,address+size,4))
    source=inspect.getsource(builder.build)
    source=source.replace("previous = json.loads((base_directory / 'source-receipt.json').read_text())", "previous = {'functions': [], 'unresolved_direct_destinations': []}")
    source=source.replace("(base_directory / 'lifted.inc').read_text()", "''")
    source=source.replace("if instruction.mnemonic == 'prfm':", "if instruction.mnemonic == 'movi' and op == 'v0.2d, #0000000000000000':\n                body = 'memset(s->q[0],0,16);break;'\n            elif instruction.mnemonic == 'prfm':")
    namespace=dict(builder.__dict__,read_va=read,WINDOWS=windows)
    exec(compile(source,__file__+':private-core-only','exec'),namespace)
    namespace['build'](payload,artifact_root,base_directory,output)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('payload','artifact-root','base-directory','discovery','output'):p.add_argument('--'+n,required=True,type=Path)
    build(**vars(p.parse_args()))
