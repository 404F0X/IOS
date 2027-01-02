"""Transfer the published APSB from the same actor's volume constructor."""
from apfs_name_select_check import B, load, memory, prepare, put, value
from apfs_hash_setup_check import LIVE

VOLUME = prepare.VOLUME
IMAGE = LIVE/'apfs-volume-image'
CONSTRUCTOR = LIVE/'apfs-volume-construct/success'


def attach(c,actor):
    # The downstream fixture already owns its mount, container and inode tree.
    # Transfer only the two header pointers and their entire referenced object.
    path = CONSTRUCTOR/f'{actor}.json.gz'
    source = load(path)
    assert not source['status'] and source['stop']==B+0xa7cba98
    prior = memory(source['blocks'])
    header = value(prior,VOLUME+0xc0)
    assert header==value(prior,VOLUME+0x38)
    published = [int.from_bytes(bytes.fromhex(d),'little') for op,pc,a,n,d in source['accesses']
                 if op=='w' and pc==B+0xa7cba88 and a==VOLUME+0xc0 and n==8]
    assert published==[header]
    block = bytes(prior[header+i] for i in range(4096))
    assert block==(IMAGE/'21G101-APSB.bin').read_bytes()
    m = memory(c['blocks'])
    assert value(m,VOLUME+0x138)==0 and not any(header+i in m for i in range(len(block)))
    for offset in (0x38,0xc0):
        assert not value(m,VOLUME+offset)
        put(c,VOLUME+offset,value(prior,VOLUME+offset))
    c['blocks'].append(dict(address=header,data=block.hex()))
    c['volume_header'] = dict(source=str(path),address=header,flags=value(prior,header+0x108),
                              oid=value(prior,header+8),xid=value(prior,header+16))


def check_reads(pair,cases):
    for a,row in pair.items():
        source = cases[a]['volume_header']
        observations = [(pc,addr,n,int.from_bytes(bytes.fromhex(data),'little'))
                        for op,pc,addr,n,data in row['accesses']
                        if op=='r' and pc in (B+0xa7cc3d8,B+0xa7cc3dc)]
        assert observations==[(B+0xa7cc3d8,VOLUME+0xc0,8,source['address']),
                              (B+0xa7cc3dc,source['address']+0x108,8,source['flags'])],observations
