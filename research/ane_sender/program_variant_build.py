"""Core-only initializeANESoCConfig map; literal jump tables stay image data."""
import argparse,inspect,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ane_worker'))
import build as builder

B=0xFFFFFE0000000000

def build(payload,artifact_root,base_directory,discovery,output,windows=None):
    receipt=json.loads(discovery.read_text())
    # 3050..3080 is the function's relative jump table. 3080 and 309c
    # are separate BTI leaf methods, not part of this initializer.
    words={int(w[0],16):bytes.fromhex(w[1]) for w in receipt['words']}
    if windows is None:
        windows=[(B+0x8EB1904,B+0x8EB3050)]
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
