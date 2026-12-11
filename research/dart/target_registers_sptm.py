"""Narrow class3 callback inspection in the existing target SPTM image."""
import argparse
import bisect
from pathlib import Path
import struct
from target_driver import macho,map_va,save

S=0xfffffff027000000


def inspect(image,output,addresses):
    from capstone import Cs,CS_ARCH_ARM64
    raw=image.read_bytes();m=macho(raw)
    def data(a,n):return raw[map_va(m,a,n):][:n]
    jumps=struct.unpack('<8i',data(S+0x8f1b8,32))
    target=S+0x8f008+jumps[3]
    code=list(Cs(CS_ARCH_ARM64,0).disasm(data(target,32),target))
    table=next(int(i.op_str.split('#')[-1],16)for i in code if i.mnemonic in ('adr','adrp') and i.op_str.startswith('x9,'))
    slots=[]
    for n in range(20):
        v=int.from_bytes(data(table+n*8,8),'little')
        slots.append(dict(index=n,slot=hex(table+n*8),raw=hex(v),
            target=hex(S+0x4000+(v&0xffffffff)) if v else None,
            status='static_authenticated_fixup_metadata_not_live_signature'))
    save(output/'sptm-class3.json',dict(image=str(image),class3_jump=hex(target),table=hex(table),slots=slots))
    rows=[]
    for a in addresses:
        # SPTM has stripped function metadata; save a deliberately bounded
        # listing, never describe this window as a completed method.
        words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str]
            for i in Cs(CS_ARCH_ARM64,0).disasm(data(a,0x800),a)]
        rows.append(dict(entry=hex(a),end=hex(a+0x800),boundary='inspection_window',words=words))
    save(output/'sptm-selected.json',rows)
    (output/'sptm-selected.asm').write_text('\n\n'.join('\n'.join(' '.join(w)for w in r['words'])for r in rows)+'\n')
    print(dict(class3_jump=hex(target),table=hex(table),slots=slots))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--image',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--addresses',nargs='*',type=lambda x:int(x,0),default=[])
    inspect(**vars(p.parse_args()))
