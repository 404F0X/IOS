"""21G93 original DART register-production path, separate finite method ABI."""
import argparse
import bisect
import json
from pathlib import Path
import struct
import sys

from target_driver import view, read, save

B=0xfffffe0000000000


def inspect(kernel,output,addresses):
    from capstone import Cs,CS_ARCH_ARM64
    output.mkdir(parents=True,exist_ok=True)
    if not (output/'experiment.json').exists():
        save(output/'experiment.json',dict(
            hypothesis='the actual DART ops producer selects a different callback from the previous generic candidates; native context flags then produce TCR/TTBR arguments',
            expected='recover actual getter and dispatch, execute original register field producer/store or stop at its real protected-call input',
            reject='equate readonly fixups with live ops selection, supply MMIO completion bits, synthesize SPTM return, or rerun accepted cases'))
    rows=[]
    for address in addresses:
        member='com.apple.driver.AppleT8110DART' if B+0x964a2f0<=address<B+0x9658000 else 'com.apple.kernel'
        raw,parsed,identity,starts=view(kernel,member)
        index=bisect.bisect_right(starts,address)-1
        a,z=starts[index:index+2]
        words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str]
            for i in Cs(CS_ARCH_ARM64,0).disasm(read(raw,parsed,a,z-a),a)]
        rows.append(dict(requested=hex(address),entry=hex(a),end=hex(z),member=identity,uuid=parsed['uuid'],words=words))
    save(output/'selected-methods.json',rows)
    (output/'selected-methods.asm').write_text('\n\n'.join('\n'.join(' '.join(w)for w in r['words'])for r in rows)+'\n')
    print(json.dumps([dict(entry=r['entry'],end=r['end'],words=len(r['words']))for r in rows]))


def table(kernel,output):
    from types import SimpleNamespace
    sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
    from research.kernelcache_image import format8_members
    raw,parsed,_,_=view(kernel,'com.apple.kernel')
    base=B+0x7004000
    fixups=format8_members(SimpleNamespace(data=raw,read=lambda a,n:raw[a-base:a-base+n]))
    rows=[]
    for offset in range(0,0x50,8):
        address=B+0x7a65ad0+offset
        value=int.from_bytes(read(raw,parsed,address,8),'little')
        rows.append(dict(address=hex(address),offset=hex(offset),raw=hex(value),fixup=fixups.get(address)))
    save(output/'actual-getter-table.json',rows)
    print(json.dumps([dict(offset=r['offset'],target=hex(r['fixup']['target'])if r['fixup']else None)for r in rows]))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--addresses',nargs='+',type=lambda x:int(x,0),required=True)
    args=vars(p.parse_args())
    inspect(**args)
    table(args['kernel'],args['output'])
