"""Continue APFS geometry into real block-count IOCTL and IOMedia getSize."""
import argparse
import ctypes as C
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace

import apfs_device_context_check as context
import apfs_device_geometry_check as geometry
import apfs_resource_caller_check as caller
import apfs_volume_mount_check as mount
from apfs_hash_setup_check import ACTORS, B, KC, LIVE, select
from apfs_name_select_check import HERE, THREAD, ctor, load, memory, put, save, value
from apfs_query_publish_check import resume
from vnode_ops_initialize_check import format8_members

ENTRY, END, GETSIZE = (B+p for p in (0xa6fa780,0xa6fa798,0xa15992c))
MEDIA, VTABLE, VTABLE_SLOT = (B+p for p in (0x18d0a000,0x7e9d628,0x7e9dbd0))
SIZE_OFFSET=0xa8
SPANS=geometry.SPANS+[(0xa6fa498,0xa6fa598),(0xa6fa780,0xa6fa798),
                     (0xa15f624,0xa15f680),(0xa15f788,0xa15f794),(0xa15992c,0xa159938)]
UNITS=geometry.UNITS+('apfs_device_count',)


def inputs(parent,actor,k,blocksize,media_bytes,*,missing_size=False,missing_media=False):
    c=resume(Path(parent)/f'blocksize-{blocksize}',actor,ENTRY,ctor.SP)
    cells=memory(c['blocks'])
    assert value(cells,mount.SLOT+0x4f4,4)==value(cells,geometry.PAGE+0x20)==blocksize
    assert value(cells,context.CONTEXT,16)==0
    assert value(cells,context.CACHE+4,2)==0 and value(cells,context.CACHE+6,2)==1
    # Preserve both sides' own zone magazines and all preceding publications.
    # These are explicit software media inputs; no hardware size is claimed.
    ctor.add(c,MEDIA,SIZE_OFFSET)
    if not missing_size:
        ctor.add(c,MEDIA+SIZE_OFFSET,8);put(c,MEDIA+SIZE_OFFSET,media_bytes)
    put(c,MEDIA,VTABLE)
    if missing_media:
        blocks=[]
        first,last=geometry.PAGE+0x10,geometry.PAGE+0x18
        for block in c['blocks']:
            start=block['address'];data=bytes.fromhex(block['data']);end=start+len(data)
            if end<=first or start>=last:blocks.append(block);continue
            if start<first:blocks.append(dict(address=start,data=data[:first-start].hex()))
            if end>last:blocks.append(dict(address=last,data=data[last-start:].hex()))
        c['blocks']=blocks
    else:put(c,geometry.PAGE+0x10,MEDIA)
    base=B+0x7004000
    fix=format8_members(SimpleNamespace(data=k.raw,read=lambda a,n:k.raw[a-base:a-base+n]))
    for addr,expected in [(geometry.DEFAULT+8,B+0xa6fa498),(VTABLE_SLOT,GETSIZE)]:
        row=fix[addr];assert row['target']==expected
        if addr==VTABLE_SLOT:assert row['auth']==1 and row['diversity']==0x6a9c and row['addrdiv']==1
        c['blocks'].append(dict(address=addr,data=expected.to_bytes(8,'little').hex(),source=row))
    c.update(media_bytes=media_bytes,media_size_missing=missing_size,media_object_missing=missing_media,
             hardware_media_source='unknown; explicit software IOMedia object and active minor mapping',
             source_boundary=dict(minor_entry=geometry.PAGE,media_pointer_field=geometry.PAGE+0x10,
                                  media=MEDIA,size_field=MEDIA+SIZE_OFFSET,vtable=VTABLE,
                                  getsize_slot=VTABLE_SLOT,getsize=GETSIZE))
    return c


def attach(c,root,slot,vnode,actor='C',sample='blockcount-4096'):
    """Transfer each side's actual A6FA794 publication to the recipient."""
    assert actor in ACTORS and slot==mount.SLOT and vnode==mount.ALT
    rows={a:load(Path(root)/sample/f'{a}.json.gz') for a in ACTORS}
    counts=[]
    for a,row in rows.items():
        assert row['stop']==END and not row['status']
        cells=memory(row['blocks']);assert value(cells,slot)==vnode
        count=value(cells,slot+0x510)
        publication=[r for r in row['accesses'] if r[:2]==['w',B+0xa6fa794]]
        assert publication==[['w',B+0xa6fa794,slot+0x510,8,count.to_bytes(8,'little').hex()]],(a,publication)
        counts.append(count)
    assert counts[0]==counts[1]
    count=value(memory(rows[actor]['blocks']),slot+0x510)
    cells=memory(c['blocks']);assert value(cells,slot)==vnode
    if slot+0x510 not in cells:ctor.add(c,slot+0x510,8)
    else:assert all(slot+0x510+j in cells for j in range(8))
    put(c,slot+0x510,count)
    return count


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    k=KC(args.kernel);words=select.source(k,args.output,SPANS)
    with TemporaryDirectory() as tmp:
        so=Path(tmp)/'count.so'
        subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror','-O2','-fPIC','-shared',
                        *[str(HERE/(s+'.c')) for s in UNITS],'-o',str(so)],check=True)
        lib=C.CDLL(str(so));execute=caller.joined_reference(words,lib.apfs_device_count_reference)
        checks=[]
        casespec=[('blockcount-512',512,0x100012345,False,False),
                  ('blockcount-4096',4096,0x100012345,False,False),
                  ('zero-media',4096,0,False,False),
                  ('large-media',512,0xffffffffffffffff,False,False),
                  ('missing-media-size',4096,0,True,False),
                  ('missing-media-object',4096,0,False,True)]
        for name,size,media_bytes,missing_size,missing_media in casespec:
            cases={a:inputs(args.parent,a,k,size,media_bytes,
                           missing_size=missing_size,missing_media=missing_media) for a in ACTORS}
            stop=B+0xa159930 if missing_size else B+0xa15f63c if missing_media else END
            missing=(MEDIA+SIZE_OFFSET,8) if missing_size else (geometry.PAGE+0x10,8) if missing_media else None
            pair,m=caller.outer.stage(args.output,name,cases,words,lib,execute,stop,missing=missing)
            count=media_bytes//size
            for a,row in pair.items():
                f=row['frame'];cells=memory(row['blocks']);initial=memory(cases[a]['blocks'])
                assert value(cells,mount.SLOT+0x4f4,4)==size
                if not missing:
                    assert f['sp']==ctor.SP and f['x'][0]==count
                    assert f['x'][19:30]==cases[a]['registers'][19:30]
                    assert f['x'][30]==B+0xa6fa794 and value(cells,mount.SLOT+0x510)==count
                    assert value(cells,context.CONTEXT,16)==0
                    assert value(cells,context.STATS)==value(initial,context.STATS)+16
                    assert value(cells,context.STATS+8)==value(initial,context.STATS+8)+16
                    assert value(cells,context.CACHE+6,2)==1
                    getsize=[r for r in row['accesses'] if r[:2]==['r',B+0xa159930]]
                    assert getsize==[['r',B+0xa159930,MEDIA+SIZE_OFFSET,8,media_bytes.to_bytes(8,'little').hex()]]
                    driver=[r for r in row['accesses'] if r[:2]==['w',B+0xa15f678]]
                    assert driver==[['w',B+0xa15f678,ctor.SP-0x28,8,count.to_bytes(8,'little').hex()]]
                else:
                    assert value(cells,mount.SLOT+0x510)==value(initial,mount.SLOT+0x510)
                    assert not any(r[:2]==['w',B+0xa6fa794] for r in row['accesses'])
                    assert value(cells,context.CONTEXT)==THREAD
                assert value(cells,geometry.PAGE,0x10)==value(initial,geometry.PAGE,0x10)
            assert value(m,THREAD+0x1a8,4)==3 and value(m,THREAD+0x4a0,4)==0x1234
            checks.append(dict(name=name,blocksize=size,media_bytes=media_bytes,
                               block_count=count if not missing else None,
                               words=pair['target']['instructions'],stop=hex(stop),missing=missing,
                               hardware_media_source='external software input; native source unknown'))
        for sample in ('blockcount-512','blockcount-4096'):
            for a in ACTORS:
                c=dict(blocks=[]);ctor.add(c,mount.SLOT,8);put(c,mount.SLOT,mount.ALT)
                assert attach(c,args.output,mount.SLOT,mount.ALT,a,sample)==0x100012345//int(sample.split('-')[1])
        save(args.output/'checks.json',dict(status='PASS_APFS_DEVICE_COUNT',rows=checks,
             prior_geometry_words_reexecuted=0,
             media_source_boundary='minor entry+0x10 maps explicit IOMedia; _size at +0xa8 remains external',
             getsize=dict(vtable=hex(VTABLE),slot=hex(VTABLE_SLOT),target=hex(GETSIZE),
                          instruction='A159930 LDR X0,[X0,#0xA8]')))
        print('PASS_APFS_DEVICE_COUNT',len(checks),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-device-geometry')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-device-count')
    run(p.parse_args())
