"""Original 21G93 ordinary APFS volume constructor versus C on separate Buses.

The raw APSB is caller input. CPU, container, heap, lock group and the five
allocation slots are an explicitly declared finite software inventory.
"""
import argparse
import copy
import ctypes as C
from pathlib import Path
import struct
import subprocess

import apfs_name_select_check as select
import apfs_resource_caller_check as caller
from apfs_hash_setup_check import LIVE
from apfs_name_select_check import B, KC, Bus, U, ctor, memory, prepare, put, save, value
from apfs_xfield_append_check import Result

HERE = Path(__file__).resolve().parent
ENTRY, END = B+0xa7cb8f0, B+0xa7cba98
VOLUME, HEADER = prepare.VOLUME, caller.INFO
STACK, SP = 0xa200000, 0xa204000
CONTAINER, DEVICE, GROUP, CPU = [B+p for p in (0x19a00000,0x19a10000,0x19a20000,0x19a30000)]
DATA, INVENTORY = B+0x19b00000, B+0x19c00000
HEAP, ZBASE, ZONE_START = B+0x7ad5e60, B+0xab60f40, 100
THREAD = select.THREAD
SPANS = [(0xa7cb8f0,0xa7cba98),(0xa7cbddc,0xa7cbe34),(0xa7a763c,0xa7a77b8),
         (0x85ed4c4,0x85ed510),(0x8026c54,0x8026e1c),(0x8088eb0,0x8089050),
         (0x7fc6720,0x7fc67f0),(0x802bbfc,0x802bc50)]


def build(out):
    so = out/'construct.so'
    subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
                    str(HERE/'apfs_volume_construct.c'),
                    str(HERE/'../typed_heap/iomalloc_allocator.c'),'-o',str(so)],check=True)
    return C.CDLL(str(so.resolve()))


def zone_index(size):
    if size <= 16:
        return 0
    if size <= 32:
        return 1
    n = size-1
    clz = 32-n.bit_length()
    return (n >> (30-clz))-(clz << 1)+0x34


def inputs(header, source):
    x = [0]*31
    x[0], x[30] = VOLUME, B+0xa7cfff0
    c = dict(name='success',entry=ENTRY,registers=x,sp=SP,return_sentinel=END,profile=1,
             blocks=[],architecture={'tpidr_el1':THREAD},initial_q=bytes(512).hex(),
             initial_nzcv=0x20000000,cpu_profile=dict(dczid_el0=4,zva_el1_allowed=True),
             header_source=source,native_inventory=False,
             provenance=['Explicit raw APSB plus caller-owned volume/container ABI.',
                         'Finite software data-heap/CPU/magazines; original and C execute real allocation.',
                         'Five supplied allocation slots: requested 0x800,0x80,0x200,8,8; smallest physical zone element16.',
                         'Private nested scratch below the live constructor frame excluded; live outer frame compared.'])
    for a,n,fill in [(STACK,0x4000,0xcc),(VOLUME,0x22e8,0),(HEADER,len(header),0),
                     (CONTAINER,0x188,0),(GROUP,0x20,0),(CPU,0x48,0),(THREAD,0x500,0),
                     (B+0xae14ce0,16,0),(B+0xae14de0,8,0),(B+0xaba38a8,8,0),(HEAP,0x20,0)]:
        ctor.add(c,a,n,fill)
    next(b for b in c['blocks'] if b['address']==HEADER)['data'] = header.hex()
    for a,v,n in [(VOLUME,CONTAINER,8),(VOLUME+0x38,HEADER,8),(CONTAINER+0x180,DEVICE,8),
                  (B+0xae14ce8,GROUP,8),(GROUP,1,4),(THREAD+0x1a0,CPU,8),
                  (THREAD+0x1a8,3,4),(THREAD+0x4a0,0x1234,4),(HEAP+0x10,2,1),
                  (HEAP+0x16,ZONE_START,2)]:
        put(c,a,v,n)
    stock = [(0x800,[DATA]),(0x80,[DATA+0x10000]),(0x200,[DATA+0x20000]),
             (16,[DATA+0x30000,DATA+0x40000])]
    for j,(size,pointers) in enumerate(stock):
        z = ZBASE+(ZONE_START+zone_index(size))*0xc0
        stats,cache,slots = [INVENTORY+j*0x1000+p for p in (0,0x100,0x200)]
        for a,n in [(z,0xc0),(stats,16),(cache,0x40),(slots,16)]:
            ctor.add(c,a,n)
        for a,v,n in [(z,z,8),(z+8,stats,8),(z+0x34,size,2),(z+0x40,cache,8),
                      (cache+4,len(pointers),2),(cache+8,slots,8)]:
            put(c,a,v,n)
        for i,p in enumerate(reversed(pointers)):
            ctor.add(c,p,size)
            put(c,slots+i*8,p)
    c.update(allocation_slots=[dict(request=n,storage=p,physical_bytes=max(n,16))
                               for n,p in zip((0x800,0x80,0x200,8,8),
                                              (DATA,DATA+0x10000,DATA+0x20000,DATA+0x30000,DATA+0x40000))])
    return c


def compare(c,t,g):
    # The constructor's live 0x40-byte frame is observable at END. Only
    # retired nested allocator/range-helper frames are function-private.
    private = (STACK,SP-0x40)
    tm,count = select.compare_memory(t,g,private)
    assert t['stop']==g['stop'],(hex(t['stop']),hex(g['stop']))
    assert t['status']==g['status']
    if not t['strict']:
        assert t['stop']==END
        assert t['frame']['sp']==g['frame']['sp']==SP-0x40
        assert t['frame']['x'][19:]==g['frame']['x'][19:]
        for a,p in [(VOLUME+0xc0,HEADER),(VOLUME+0xd0,DEVICE),(VOLUME+0x2090,DATA),
                    (VOLUME+0x20a8,DATA+0x10000),(VOLUME+0x2100,DATA+0x20000),
                    (VOLUME+0x2118,DATA+0x30000),(VOLUME+0x2120,DATA+0x40000)]:
            assert value(tm,a)==p,(hex(a),hex(value(tm,a)))
        assert value(tm,B+0xae14de0)==value(tm,B+0xaba38a8)==2704
        assert value(tm,GROUP+0x10,4)==1 and value(tm,VOLUME+0x2108,4)==0x22000000
    elif g['result']['pending']['target']:
        p,q = g['result']['pending'],t['pending'][-1]
        for key in ('pc','target','return_pc'):
            assert p[key]==q[key]
        for i,arg in enumerate(p['arguments']):
            if p['defined_argument_mask'] & (1<<i):
                assert arg==q['arguments'][i]
    return count


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--output',type=Path,default=LIVE/'apfs-volume-construct')
    p.add_argument('--header',type=Path,help='Raw APSB, at least 0x454 bytes (normally4096).')
    args = p.parse_args()
    out = args.output
    out.mkdir(parents=True,exist_ok=True)
    if args.header:
        header = args.header.read_bytes()
        assert len(header)>=0x454,'APSB is shorter than 0x454 bytes'
        source = str(args.header)
    else:
        header = bytearray(4096)
        header[0x20:0x24] = b'APSB'
        struct.pack_into('<III',header,0x74,2,0x40000002,0x40000002)
        header = bytes(header)
        source = 'synthetic APSB software input'
    words = select.source(KC(args.kernel),out,SPANS)
    lib = build(out)
    execute = caller.joined_reference(words,lib.apfs_volume_construct_reference)
    base = inputs(header,source)
    cases = [base]
    optional = copy.deepcopy(base)
    optional['name'] = 'optional-types'
    put(optional,HEADER+0x38,value(memory(optional['blocks']),HEADER+0x38)|0x60)
    put(optional,HEADER+0x410,2,4)
    put(optional,HEADER+0x414,0x40000002,4)
    cases.append(optional)
    rejected = copy.deepcopy(base)
    rejected['name'] = 'invalid-type-logger-boundary'
    put(rejected,HEADER+0x74,3,4)
    cases.append(rejected)
    missing = copy.deepcopy(base)
    missing['name'] = 'missing-header-boundary'
    missing['blocks'] = [b for b in missing['blocks'] if b['address']!=HEADER]
    cases.append(missing)
    rows = []
    for c in cases:
        folder = out/c['name']
        folder.mkdir(exist_ok=True)
        select.compressed(folder/'input.json.gz',c)
        t = select.prior.raw(c,*words)
        select.compressed(folder/'target.json.gz',t)
        g = execute(lib,c)
        select.compressed(folder/'C.json.gz',g)
        accesses = compare(c,t,g)
        rows.append(dict(name=c['name'],stop=hex(t['stop']),status=t['status'],
                         instructions=t['instructions'],ordered_accesses=accesses))
    result = dict(status='PASS_APFS_VOLUME_CONSTRUCT',header_source=source,
                  native_inventory=False,allocation_backend='existing iomalloc_zone_cache_reference',
                  rows=rows,success_outputs=[str(out/'success'/f'{a}.json.gz') for a in ('target','C')],
                  unsupported=['Constructor after A7CBA98','Invalid-type diagnostic callee',
                               'Allocation exhaustion/free unwind','Contended or slow lock-group reference'])
    save(out/'checks.json',result)
    print(result)


if __name__=='__main__':
    main()
