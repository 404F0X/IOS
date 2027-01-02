"""Insert the mounted ResourceFork's name using both real cached allocation paths."""
import argparse
import copy
from pathlib import Path

import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
import vfs_string_cache_check as cache
from apfs_hash_setup_check import ACTORS, B, KC, LIVE
from apfs_name_select_check import SCRATCH, THREAD, ctor, load, memory, put, save, value
from apfs_query_check import free
from apfs_query_decode_check import HEAP, ZONE_START, declare
from apfs_query_mount_check import EXPECTED, RETIRED, SP, check_caller
from vfs_string_cache_check import BUFFER, ENTRY, MASK, TABLE

ENTRY_SLOT = B+0x7a66f20
ENTRY_ZONE = free.ZBASE+202*0xc0
BUFFER_ZONE = free.ZBASE+(ZONE_START+1)*0xc0
BASE = B+0x18b00000
FORK_ENTRY, FORK_BUFFER = ENTRY+0x100, BUFFER+0x100
POLICY = B+0x8090af4
SPANS = cache.SPANS+[(0x8026c98,0x8026e1c),(0x8088eb0,0x8089050),(0x7fc6720,0x7fc67f0)]
TABLE_FIELDS = {cache.CRC,cache.LOCK,B+0xab82998,MASK,B+0x7a67c64,TABLE}


def caller(args,actor):
    origin = load(args.parent/f'{actor}-input.json.gz')
    c = cache.caller(args.parent,actor,name=EXPECTED,stack=SP,
                     name_address=origin.get('reused_scratch',SCRATCH))
    if c.get('shared_source'):
        m = memory(c['blocks'])
        assert all(address in m for address in TABLE_FIELDS)
        assert value(m,MASK+16,4)==1 and value(m,THREAD+0x514,1)==0
        assert value(m,ENTRY+16)==BUFFER and value(m,ENTRY+28,4)==1
    else:
        add_table(c,args.table,actor)
    return c


def add_table(c,table,actor):
    ready = load(table/f'{actor}.json.gz')
    assert ready['stop']==B+0x818d620 and not ready['status']
    current = memory(c['blocks'])
    blocks = [b for b in ready['blocks'] if b['address'] in TABLE_FIELDS]
    assert {b['address'] for b in blocks}==TABLE_FIELDS
    for b in blocks:
        assert not any(b['address']+i in current for i in range(len(b['data'])//2))
    c['blocks'].extend(blocks)
    ctor.add(c,THREAD+0x514,1)
    c.update(table_source=str(table),software_deferred_unlock_flag=0)


def inventory(c,k):
    m = memory(c['blocks'])
    assert value(m,HEAP+0x16,2)==ZONE_START
    if c.get('shared_source'):
        assert value(m,ENTRY_SLOT)==ENTRY_ZONE
        for i,(zone,storage) in enumerate(((ENTRY_ZONE,FORK_ENTRY),(BUFFER_ZONE,FORK_BUFFER))):
            base = BASE+0x1000*i
            local,slots = base+0x100,base+0x200
            assert value(m,zone)==zone and value(m,zone+8)==base
            assert value(m,zone+0x34,2)==32 and value(m,zone+0x40)==local
            prior = 64 if zone==BUFFER_ZONE and c.get('name_zone_inventory') else 32
            assert value(m,base)==prior and value(m,local+4,2)==value(m,slots)==0
            assert value(m,local+8)==slots
            ctor.add(c,storage,32)
            put(c,local+4,1,2)
            put(c,slots,storage)
        c.update(shared_name_inventory=True)
        return
    if HEAP+0x14 not in m:
        declare(c,k,HEAP+0x14,2)
    ctor.add(c,ENTRY_SLOT,8)
    put(c,ENTRY_SLOT,ENTRY_ZONE)
    for i,(zone,storage) in enumerate(((ENTRY_ZONE,ENTRY),(BUFFER_ZONE,BUFFER))):
        base = BASE+0x1000*i
        stats,local,slots = base,base+0x100,base+0x200
        for addr,n in [(zone,0xc0),(stats,16),(local,0x40),(slots,64),(slots+0x100,64),(storage,32)]:
            ctor.add(c,addr,n)
        for addr,n,v in [(zone,8,zone),(zone+8,8,stats),(zone+0x34,2,32),(zone+0x40,8,local),
                         (local+4,2,1),(local+8,8,slots),(local+16,8,slots+0x100),(slots,8,storage)]:
            put(c,addr,v,n)
    c.update(native_zone_inventory=False,entry_zone_index=202,data_zone_index=ZONE_START+1)


def run(args):
    calls = {a:caller(args,a) for a in ACTORS}
    populate(args.output,KC(args.kernel),calls,EXPECTED,check_caller,retired=RETIRED)


def populate(out,k,calls,filename,check,*,retired=None):
    out.mkdir(parents=True,exist_ok=True)
    lib = cache.build(out)
    words = select.source(k,out,SPANS)
    stack = calls['C']['sp']
    vnode = calls['C']['registers'][21]
    shared = bool(calls['C'].get('shared_source'))
    assert all(bool(c.get('shared_source'))==shared for c in calls.values())
    entry,buffer = (FORK_ENTRY,FORK_BUFFER) if shared else (ENTRY,BUFFER)
    if shared:
        before = memory(calls['C']['blocks'])
        source_length = value(before,ENTRY+24,4)
        assert 0<source_length<=32 and value(before,ENTRY+16)==BUFFER
        source_text = bytes(before[BUFFER+j] for j in range(source_length))
        assert source_text[-1]==0 and source_text!=filename+b'\0'
        source_bucket = TABLE+8*(cache.scalar_hash(source_text[:-1])&2047)
        assert value(before,source_bucket)==ENTRY and value(before,ENTRY+8)==source_bucket
        assert value(before,ENTRY+28,4)==1
        expected_filled = value(before,MASK+16,4)+(value(before,TABLE+8*(cache.scalar_hash(filename)&2047))==0)
    state = cache.State()
    def reference(library,c):
        return cache.reference(library,c,state)
    def stage(name,cases,end,**kwargs):
        return outer.stage(out,name,cases,words,lib,reference,end,private_end=stack+0xf0,
                           retired_stack=retired,**kwargs)
    if not shared:
        stage('request',copy.deepcopy(calls),B+0x8189cac,missing=(ENTRY_SLOT,8))
    for c in calls.values():
        inventory(c,k)
    results,m = stage('insert',calls,cache.CALLER)
    check(m)
    expected_hash = cache.scalar_hash(filename)
    assert state.hash==expected_hash and state.bucket==TABLE+8*(expected_hash&2047)
    assert value(m,state.bucket)==entry and value(m,entry+8)==state.bucket
    assert value(m,entry+16)==buffer and value(m,entry+24,4)==len(filename)+1
    assert value(m,entry+28,4)==1 and value(m,MASK+16,4)==(expected_filled if shared else 1)
    if shared:
        assert bytes(m[BUFFER+j] for j in range(source_length))==source_text
        assert value(m,ENTRY+16)==BUFFER and value(m,ENTRY+24,4)==source_length
        assert value(m,ENTRY+28,4)==1
        if source_bucket==state.bucket:
            assert value(m,entry)==ENTRY and value(m,ENTRY+8)==entry
        else:
            assert value(m,source_bucket)==ENTRY and value(m,ENTRY+8)==source_bucket
    assert value(m,state.mutex+8)==0 and value(m,THREAD+0x1a8,4)==0
    assert bytes(m[buffer+j] for j in range(len(filename)+1))==filename+b'\0'
    stats = []
    for base in (BASE,BASE+0x1000):
        prior = value(before,base) if shared else 0
        assert value(m,base)==prior+32
        stats.append(value(m,base))
        assert value(m,base+0x104,2)==0 and value(m,base+0x200)==0
    for a,c in calls.items():
        old = results[a]
        c.update(entry=cache.CALLER,blocks=old['blocks'])
        if a=='target':
            f = old['frame']
            assert f['sp']==stack
            c.update(registers=f['x'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
        else:
            c['registers'][0] = old['result']['value']
        assert c['registers'][0]==buffer
    _,m = stage('vnode-publication',calls,POLICY,pending=True)
    assert value(m,vnode+0xb8)==buffer
    check(m)
    save(out/'checks.json',dict(stop=hex(POLICY),hash=hex(expected_hash),bucket=expected_hash&2047,
         name=filename.decode(),refs=1,stats=stats,
         buffer=hex(buffer),shared_source=shared,native_zone_inventory=False))


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--parent',type=Path,default=LIVE/'apfs-query-mount/queue')
    parser.add_argument('--table',type=Path,default=LIVE/'vfs-string-cache/table')
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-query-cache')
    run(parser.parse_args())
