"""Compose the named-device constructor with the current mount and cache.

Use the saved constructor registers on the same actor's current inventory.
The name branch runs separately; only the resulting memory is carried back
to the caller. The existing null-name path is retained as a strict stop.
"""
import argparse
import copy
from pathlib import Path

from apfs_device_buffers_check import APFS_BYTES,IO_BYTES
from apfs_device_geometry_check import DESC
from apfs_nx_media_check import (ACTORS,B,KC,LIVE,NAME,add_words,
    compressed,drive,load,memory,parent,save,select,stop,value)

PATH=B+0x1d6c0000
CONSTRUCT=B+0xa6fa6b0
DONE=B+0xa6fa73c
CALLER=B+0xa7ec2f4
LINK=B+0xa7f98d8
SOFTWARE_NAME=b'disk0s1\0'


def image(k):
    return add_words(k,parent.image(k),[(0xa6fa6b0,0xa6fa718),
        (0xa6fa738,0xa6fa73c),(0xa7ec2f4,0xa7ec318)])


def named(root,cases,k,words,source):
    helpers=copy.deepcopy(cases)
    for a,c in helpers.items():
        saved=load(source/f'missing-path-{a}.json.gz')
        m=memory(c['blocks']);dev=c['registers'][24]
        assert saved['entry']==CONSTRUCT and saved['registers'][19]==dev
        assert saved['registers'][21]==DESC and saved['registers'][25]==APFS_BYTES
        assert value(m,dev+0x560)==value(m,DESC+16)==0
        assert saved['sp']<c['sp'] and not any(PATH+i in m for i in range(32))
        for key in ('entry','registers','sp','initial_q','initial_nzcv'):c[key]=saved[key]
        raw=b'/dev/'+SOFTWARE_NAME
        parent.dictionary.replace(c,DESC+16,8,PATH)
        parent.dictionary.replace(c,PATH,32,int.from_bytes(raw,'little'))
        assert parent.section(k,B+0x798cacd,6)[0]==b'/dev/\0'
    rows=stop(root,'constructor',helpers,words,k,DONE)
    for a,c in cases.items():
        prior=memory(c['blocks']);h=helpers[a];m=memory(h['blocks'])
        addr=value(m,dev+0x560);n=len(SOFTWARE_NAME)
        assert addr and addr!=PATH+5 and bytes(m[addr+i] for i in range(n))==SOFTWARE_NAME
        for field in (APFS_BYTES,IO_BYTES):assert value(m,field)==value(prior,field)+n
        # Live mount locals and the adopted NXSB remain disjoint from this subframe.
        assert all(m[p]==prior[p] for p in range(c['sp'],c['sp']+0x110))
        assert value(m,dev+8)==c['registers'][22]
        c.update(blocks=h['blocks'],entry=CALLER,
                 caller_profile='composed named constructor, software /dev/disk0s1',
                 device_accounting='device plus allocated name and cache',
                 io_accounting='retained I/O state plus allocated name')
    return dict(rows=rows,address=hex(addr),bytes=n,software_path=raw[:-1].decode())


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        root=args.output/name
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        for c in cases.values():assert c['entry']==NAME and c['registers'][1]==0
        missing=stop(root,'no-path',copy.deepcopy(cases),words,k,LINK,
                     [1,B+0x7fc68d0,0,8])
        alloc=named(root,cases,k,words,args.source)
        rows=stop(root,'cached',cases,words,k,LINK)
        for a,c in cases.items():
            x=c['registers'];m=memory(c['blocks']);cache=x[25]
            assert x[0]==cache and x[30]==B+0xa7ec318
            assert bytes(m[cache+0x198+j] for j in range(len(SOFTWARE_NAME)))==SOFTWARE_NAME
            assert value(m,cache+0x180)==x[22] and value(m,x[26]+16)==423
            compressed(root/f'{a}.json.gz',c)
        reports[name]=dict(missing=missing,alloc=alloc,cache_name=rows,link_mode=x[1])
        print(name,alloc['address'],x[1],flush=True)
    status='PASS_APFS_NX_NAME'
    save(args.output/'compact.json',dict(status=status,reports=reports,
         stop=hex(LINK),hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-media')
    p.add_argument('--source',type=Path,default=LIVE/'apfs-device-caller/w1')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-name')
    run(p.parse_args())
