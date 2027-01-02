"""Narrow original KC/SPTM instruction backing for DART context handoff."""
import argparse
from pathlib import Path
from target_driver import view, macho, save

B=0xfffffe0000000000
S=0xfffffff027000000


def decode(data,address):
    from capstone import Cs,CS_ARCH_ARM64
    decoder=Cs(CS_ARCH_ARM64,0)
    rows=[]
    for n in range(0,len(data),4):
        part=data[n:n+4];pc=address+n
        ins=next(decoder.disasm(part,pc),None)
        rows.append([hex(pc),part.hex(),ins.mnemonic if ins else '.word',
                     ins.op_str if ins else hex(int.from_bytes(part,'little'))])
    return rows


def segment_read(raw,parsed,address,length):
    """KC executable segment padding can contain real out-of-section code."""
    matches=[s for s in parsed['segments'] if s['va']<=address and
             address+length<=s['va']+s['file_size']]
    if len(matches)!=1:raise ValueError(f'not uniquely file-backed by segment: {address:#x}')
    seg=matches[0];offset=seg['file_offset']+address-seg['va']
    return raw[offset:offset+length],dict(segment=seg['name'],file_offset=hex(offset),
        segment_va=hex(seg['va']),length=length)


def inspect(kernel,sptm,output):
    from capstone import Cs,CS_ARCH_ARM64
    output.mkdir(parents=True,exist_ok=True)
    raw,parsed,identity,_=view(kernel,'com.apple.kernel')
    rows=[]
    for name,a,z in (('KC-GXF-wrapper',B+0xa8c8cc4,B+0xa8c8cf8),
                     ('KC-GXF-helper',B+0x7fc5358,B+0x7fc53c0),
                     ('KC-DART-context-init',B+0x816d998,B+0x816e900),
                     ('KC-DART-config-callers',B+0x816c2fc,B+0x816c854)):
        data,origin=segment_read(raw,parsed,a,z-a)
        words=decode(data,a)
        rows.append(dict(name=name,entry=hex(a),end=hex(z),uuid=parsed['uuid'],origin=origin,words=words))
    raw=sptm.read_bytes();parsed=macho(raw)
    for name,a,z in (('SPTM-request9',S+0x7c190,S+0x7c4b8),
                     ('SPTM-DART-initial-publication',S+0x78b00,S+0x7a834),
                     ('SPTM-DART-context-helpers',S+0x7a834,S+0x7b418),
                     ('SPTM-config-handoff',S+0x7f4d8,S+0x801c0),
                     ('SPTM-allocator-root-init',S+0x801c0,S+0x81398),
                     ('SPTM-private-context-init',S+0x81398,S+0x83500)):
        data,origin=segment_read(raw,parsed,a,z-a)
        words=decode(data,a)
        rows.append(dict(name=name,entry=hex(a),end=hex(z),origin=origin,words=words))
    a,z=S+0x83400,S+0x84400
    data,origin=segment_read(raw,parsed,a,z-a)
    rows.append(dict(name='SPTM-private-flags-producer',entry=hex(a),end=hex(z),origin=origin,words=decode(data,a)))
    a,z=S+0x853c8,S+0x86100
    data,origin=segment_read(raw,parsed,a,z-a)
    rows.append(dict(name='SPTM-child-producer',entry=hex(a),end=hex(z),origin=origin,words=decode(data,a)))
    save(output/'selected-words.json',rows)
    for row in rows:(output/(row['name']+'.asm')).write_text('\n'.join(' '.join(w)for w in row['words'])+'\n')
    print([dict(name=r['name'],words=len(r['words']))for r in rows])


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','sptm','output'):p.add_argument('--'+n,type=Path,required=True)
    inspect(**vars(p.parse_args()))
