"""Materialize a ResourceFork attribute directly from each actor's held query result."""
import argparse
import copy
from pathlib import Path
import struct

import apfs_name_select_check as select
import apfs_query_check as query
from apfs_hash_setup_check import ACTORS, B, KC, LIVE
from apfs_name_select_check import THREAD, ctor, load, memory, put, save, value
from apfs_query_check import SP, WORK, QUERY_SP, data
from vnode_ops_initialize_check import section

ENTRY, END = B+0xa79e914,B+0xa79e92c
VIEW, HEAP = B+0x7f71250,B+0x7ad5e60
ZONE_START = 100
ZONE = query.free.ZBASE+(ZONE_START+4)*0xc0
CACHE, STATS, SLOTS = B+0x18700000,B+0x18710000,B+0x18720000
SPANS = [(0xa79e914,0xa79e92c),(0xa79f53c,0xa79f5dc),(0xa79f628,0xa79f640),
         (0xa79f750,0xa79f7d4),(0xa79f8d0,0xa79f8f4),(0xa79fa40,0xa79fa5c),
         (0xa79fc40,0xa79fc8c),(0xa79fdac,0xa79fde8),(0xa79ff44,0xa79ff4c),
         (0xa7a0340,0xa7a0388),(0xa7a03e0,0xa7a040c),(0xa7a0478,0xa7a0484),
         (0xa7a05e4,0xa7a05f4),
         (0x85ed560,0x85ed578),(0x8026c54,0x8026e1c),(0x8088eb0,0x8089050),
         (0x7fc6720,0x7fc67f0),(0x8125fcc,0x8126044),(0x7fc68c0,0x7fc6924),
         (0x7fc0a50,0x7fc0b2c)]
STACK_PCS = (0xa79e914,0xa79e928)


def declare(c,k,address,n):
    raw,proof = section(k,address,n)
    c['blocks'].append(dict(address=address,data=raw.hex(),source=proof))
    return raw


def resume(parent,actor,k):
    c = load(parent/f'{actor}-input.json.gz')
    old = load(parent/f'{actor}.json.gz')
    assert old['stop']==ENTRY and not old['status']
    c.update(entry=ENTRY,blocks=old['blocks'],sp=SP)
    if actor=='target':
        frame = old['frame']
        assert frame['sp']==SP
        c.update(registers=frame['x'],initial_q=frame['q'],initial_nzcv=frame['nzcv']<<28)
    else:
        c['registers'][24] = old['result']['value']
    x = c['registers']
    assert (x[19],x[21],x[25])==(QUERY_SP+8,WORK,WORK+0x340)
    for addr in (0xa7a0290,0xa7a02c8,0xa7a0314):
        declare(c,k,B+addr,4)
    return c


def inventory(c,k):
    # The view descriptor and data-heap ID come from the image. The heap
    # start is runtime input. The 95-byte request selects start + 4.
    for address,n in [(VIEW+0x48,4),(VIEW+8,8),(VIEW+0x20,2),(HEAP,8),(HEAP+0x10,1)]:
        if not (c.get('shared_source') and address in memory(c['blocks'])):
            declare(c,k,address,n)
    sizes,proof = section(k,B+0x7014838,58)
    slot_size = next(n for n in struct.unpack('<29H',sizes) if n>=95)
    assert slot_size==96
    for addr,n in [(HEAP+0x16,2),(ZONE,0xc0),(CACHE,0x40),(STATS,16),(SLOTS,8),
                   (data.RECORD,slot_size)]:
        if not (c.get('shared_source') and addr==HEAP+0x16):
            ctor.add(c,addr,n)
    for addr,n,v in [(HEAP+0x16,2,ZONE_START),(ZONE,8,ZONE),(ZONE+8,8,STATS),
                     (ZONE+0x34,2,slot_size),(ZONE+0x40,8,CACHE),(CACHE+4,2,1),
                     (CACHE+8,8,SLOTS),(SLOTS,8,data.RECORD)]:
        if c.get('shared_source') and addr==HEAP+0x16:
            assert value(memory(c['blocks']),addr,n)==v
        else:
            put(c,addr,v,n)
    c.update(explicit_data_heap_start=ZONE_START,slot_size=slot_size,size_table=proof,
             native_zone_inventory=False)


def check_record(cells,record,*,slot=QUERY_SP+8):
    name = b'com.apple.ResourceFork\0'
    expected = struct.pack('<BBH4xQIHH',4,1,95,0x12345,1,len(name),len(data.STREAM))+name+data.STREAM
    assert value(cells,slot)==record==data.RECORD
    assert bytes(cells[record+j] for j in range(96))==expected+b'\0'
    assert value(cells,STATS)==96 and value(cells,SLOTS)==0 and value(cells,CACHE+4,2)==0


def run(args):
    out = args.output
    out.mkdir(parents=True,exist_ok=True)
    k = KC(args.kernel)
    lib = query.build(out)
    words = select.source(k,out,SPANS)
    cases = {a:resume(args.parent,a,k) for a in ACTORS}
    if not (cases['C'].get('shared_source')):
        missing,_ = query.stage(out,'request',copy.deepcopy(cases),words,lib,B+0x8026c88,
                                missing=(VIEW+0x48,4),stack=STACK_PCS)
        assert missing['target']['strict_before_frame']['x'][20]==95
    for c in cases.values():
        inventory(c,k)
    pair,m = query.stage(out,'record',cases,words,lib,END,stack=STACK_PCS)
    assert pair['target']['frame']['x'][0]==pair['C']['result']['value']==data.RECORD
    for actor,row in pair.items():
        cells = memory(row['blocks'])
        check_record(cells,data.RECORD)
        assert value(cells,data.ACCOUNT)==cases[actor].get('mount_charge',0)+6270
        assert value(cells,THREAD+0x1a8,4)==value(memory(cases[actor]['blocks']),THREAD+0x1a8,4)
    save(out/'checks.json',dict(record=hex(data.RECORD),size=95,zone_size=96,charged=value(m,data.ACCOUNT),
                                name_bytes=23,payload_bytes=48,stop=hex(END),native_zone_inventory=False))


if __name__=='__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-query-drop/success')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-query-decode')
    run(p.parse_args())
