"""Private AP205 descriptor writer and firmware AFPP dependency extension."""
import argparse
import inspect
import json
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ane_worker'))
import build as builder
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'avd'))
from locate import macho,map_va

AP_WINDOWS=((0xFFFFFE0008F05C8C,0xFFFFFE0008F05CD8),)
FW_WINDOWS=((0x8841C,0x887B8),(0x3F868,0x3F97C),(0x3D92C,0x3D9B0))

def build(kernel,payload,artifact_root,base_directory,output):
    kr=kernel.read_bytes()
    entry=next(e for e in macho(kr)['entries'] if e['id']=='com.apple.driver.AppleH16ANEInterface')
    image=macho(kr,entry['file_offset'])
    read_firmware=builder.read_va
    def read(raw,segments,address,size):
        if address>=0x100000000:
            off=map_va(image,address,size)
            return kr[off:off+size]
        return read_firmware(raw,segments,address,size)
    source=inspect.getsource(builder.build).replace("if instruction.mnemonic == 'prfm':", """if instruction.mnemonic == 'movi' and op == 'v0.2d, #0000000000000000':
                body = 'memset(s->q[0],0,16);break;'
            elif instruction.mnemonic == 'prfm':""")
    ns=dict(builder.__dict__,read_va=read,WINDOWS=AP_WINDOWS+FW_WINDOWS)
    exec(compile(source,__file__+':private-afpp-lifter','exec'),ns)
    ns['build'](payload,artifact_root,base_directory,output)
    receipt=json.loads((output/'source-receipt.json').read_text())
    receipt['ap_component']='com.apple.driver.AppleH16ANEInterface, existing T8132 21G101 kernelcache'
    receipt['kernel']=str(kernel)
    (output/'source-receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','payload','artifact-root','base-directory','output'):
        p.add_argument('--'+n,required=True,type=Path)
    build(**vars(p.parse_args()))
