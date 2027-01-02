"""Build complete actual non-allocating instance and MetaClass constructors."""
import argparse
import json
from pathlib import Path
from program_variant_build import build as variant_build
from provider_construct_discover import discover,B


def build(kernel,payload,artifact_root,base_directory,output):
    discover(kernel,artifact_root,output)
    receipt=json.loads((output/'discovery.json').read_text())
    selected={B+0x88B0980,B+0x88B08BC,B+0x86194C4,B+0x857EE2C,B+0x857D86C}
    functions=[f for f in receipt['functions']if int(f['entry'],16)in selected]
    windows=[(int(f['entry'],16),int(f['end'],16))for f in functions]
    (output/'map-input.json').write_text(json.dumps(dict(words=[w for f in functions for w in f['words']]),indent=2)+'\n')
    variant_build(payload,artifact_root,base_directory,output/'map-input.json',output/'map',windows=windows)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','payload','artifact-root','base-directory','output'):
        parser.add_argument('--'+n,type=Path,required=True)
    build(**vars(parser.parse_args()))
