"""Read a 21G101 volume from the XNU cache return and five offline blocks.

The mount caller uses image geometry and a non-null options argument.
The separate C object reader starts with that caller's actual output bytes.
Checkpoint validation uses a fresh NXSB function ABI, not a simulated call
from the mount path beyond the hw.memsize request.
"""
import argparse
from pathlib import Path

import apfs_buf_getblk_check as getblk
import apfs_buf_incore_check as incore
import apfs_buf_release_check as release
import apfs_device_first_block_check as first
import apfs_nx_mount_check as mount
import apfs_restore_volume_check as volume
from apfs_nx_options_check import (ACTORS,KC,LIVE,OPTIONS,load,memory,
    parent,save,select)


def read_zero(root,source,k):
    cases={a:load(source/f'read-{a}.json.gz') for a in ACTORS}
    for c in cases.values():
        assert c['entry']==first.READ and c['registers'][23]==OPTIONS
        assert c['registers'][27]==6998196224
    cold=first.drive(root/'cold',cases,first.image(k),k,first.REQUEST)
    assert not cold[-1]['strict']
    call,lookup,_=getblk.prepare(root/'getblk',cases,k,getblk.image(k))
    cases=incore.lookup(root/'incore',cases,k)
    block,_=first.restore_block()
    words=release.image(k)
    copy=release.consume(root/'release',cases,k,words,block)
    freed=release.release(root/'release',cases,k,words,block)
    return cases,dict(cold=cold,call=call,hash_read=lookup,copy=copy,release=freed)


def resolve(root,blocks,image,zero,k):
    # Block zero is deliberately absent from the offline backing dictionary.
    media={int(p.stem):p.read_bytes() for p in blocks.glob('*.block') if p.stem!='0'}
    assert all(len(b)==volume.BS for b in media.values())
    with volume.reader() as fn:
        status,reads,v=volume.read_volume(fn,{0:zero,**media})
    ref=load(image/'volume.json')
    assert status==0 and reads==[r['paddr'] for r in ref['objects']],(status,reads)
    assert bytes(v.superblock)==(image/'21G101-APSB.bin').read_bytes()
    assert v.xid==ref['xid'] and v.volume_oid==ref['volume_oid']
    assert v.name.decode()==ref['volume']
    active=media[v.checkpoint]
    delta=[j for j in range(8,volume.BS) if zero[j]!=active[j]]
    assert delta==[984]
    frames,validation=mount.validate(root/'checkpoint',mount.header.fixture(active),k)
    assert all(c['entry']==mount.header.RETURN and not c['registers'][0]
               for c in frames.values())
    fields=load(root/'checkpoint/fields.json')['fields']
    assert fields['xid']==v.xid and fields['object_map_oid']==v.omap
    assert fields['block_count']==v.blocks and fields['block_size']==volume.BS
    (root/'21G101-APSB.bin').write_bytes(bytes(v.superblock))
    return dict(reads=reads,first_block='APFS caller output after buf_brelse',
                following_blocks='offline partition',volume=v.name.decode(),
                oid=v.volume_oid,xid=v.volume_xid,block=v.volume_block,
                nxsb_payload_differences=delta,active_validation=validation)


def run(args):
    root=args.output;k=KC(args.kernel)
    cases,io=read_zero(root,args.parent,k)
    returned=set()
    for c in cases.values():
        cells=memory(c['blocks']);dst=c['registers'][0]
        returned.add(bytes(cells[dst+i] for i in range(volume.BS)))
    assert len(returned)==1
    validated,header=mount.validate(root/'header',cases,k)
    capacity=mount.capacity(root,validated,k,mount.image(k),short=False,options=True)
    for c in validated.values():
        assert c['registers'][23]==OPTIONS and c['entry']==mount.SYSCTL
        assert parent.section(k,c['registers'][0],11)[0]==b'hw.memsize\0'
    selected=resolve(root,args.blocks,args.image,returned.pop(),k)
    status='PASS_APFS_BUF_VOLUME'
    save(root/'compact.json',dict(status=status,io=io,header=header,
        capacity=capacity,volume=selected,stop=hex(mount.SYSCTL),hardware_input=False))
    print(status,selected['reads'],selected['volume'],flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-options')
    p.add_argument('--blocks',type=Path,default=LIVE/'apfs-restore-volume')
    p.add_argument('--image',type=Path,default=LIVE/'apfs-volume-image')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-buf-volume')
    run(p.parse_args())
