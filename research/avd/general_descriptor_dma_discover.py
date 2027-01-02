"""Locate the authenticated IOGeneralMemoryDescriptor DMA method by LC bounds."""
import argparse
import bisect
import json
from pathlib import Path
import struct
from capstone import Cs,CS_ARCH_ARM64
from general_descriptor_build import image_binding,B
from locate import macho


def discover(kernel,output):
    raw,outer,image,fixups=image_binding(kernel)
    entry=next(e for e in outer['entries']if e['id']=='com.apple.kernel')
    inner=macho(raw,entry['file_offset']);pos=entry['file_offset']+32;fs=None
    for _ in range(struct.unpack_from('<I',raw,entry['file_offset']+16)[0]):
        cmd,size=struct.unpack_from('<II',raw,pos)
        if cmd==0x26:fs=struct.unpack_from('<II',raw,pos+8)
        pos+=size
    assert fs
    cursor=next(s['va']for s in inner['segments']if s['file_offset']==entry['file_offset'])
    starts=[];value=shift=0
    for byte in raw[fs[0]:sum(fs)]:
        value|=(byte&127)<<shift
        if byte&128:shift+=7;continue
        if not value:break
        cursor+=value;starts.append(cursor);value=shift=0
    address=fixups[B+0x7A9B610]['target']
    n=bisect.bisect_right(starts,address);a,z=starts[n-1:n+1]
    assert a==address==B+0x86630F0
    cs=Cs(CS_ARCH_ARM64,0)
    words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str]for i in cs.disasm(
        bytes(image.raw_byte(a+n)for n in range(z-a)),a)]
    assert len(words)*4==z-a
    output.mkdir(parents=True,exist_ok=True)
    report=dict(entry=hex(a),end=hex(z),bounds='kernel LC_FUNCTION_STARTS',words=words,
        selector=hex(0x1000001),vtable_field=hex(B+0x7A9B610),fixup=fixups[B+0x7A9B610],
        public_source='xnu10063.141.1 iokit/Kernel/IOMemoryDescriptor.cpp:2964..3343')
    (output/'source.json').write_text(json.dumps(report,indent=2)+'\n')
    (output/'target.asm').write_text('\n'.join(' '.join(w)for w in words)+'\n')
    print(json.dumps(dict(entry=hex(a),end=hex(z),words=len(words))))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','output'):p.add_argument('--'+n,type=Path,required=True)
    discover(**vars(p.parse_args()))
