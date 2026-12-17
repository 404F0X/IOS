"""Run the whole volume constructor prefix with the mounted file's lock groups."""
import argparse
import ctypes as C
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import apfs_fsync_check as fsync
import apfs_volume_construct_check as construct
import apfs_volume_locks_check as locks
import apfs_volume_handoff as volume
import apfs_resource_caller_check as caller
from apfs_hash_setup_check import B, ACTORS, LIVE, KC, HERE, Bus, U, Result, select
from apfs_name_select_check import ctor, value, memory, put, save, prepare

GROUPS = B+0xae14ce0
VOLUME = prepare.VOLUME


def region(blocks,addr):
    return next(b for b in blocks if b['address']==addr)


def inputs(mounted):
    m = memory(mounted['blocks'])
    c = construct.inputs((volume.IMAGE/'21G101-APSB.bin').read_bytes(),'21G101 system APSB')
    # Reuse the existing group's counters, attributes, tag and container identity.
    group,attr = value(m,GROUPS+8),value(m,GROUPS)
    assert group==value(m,GROUPS+16)
    for addr in (group,attr,B+0x700da10):
        c['blocks'].append(dict(region(mounted['blocks'],addr)))
    ctor.add(c,GROUPS+16,16)
    ctor.add(c,locks.SPINGROUP,32)
    for addr,p in [(GROUPS,attr),(GROUPS+8,group),(GROUPS+16,group),(GROUPS+24,locks.SPINGROUP),
                   (construct.CONTAINER+0x180,value(m,VOLUME+0xd0))]:
        put(c,addr,p)
    c.update(group_source='mounted pressure fixture',spin_group=locks.SPINGROUP)
    return c


def transfer(c,source,actor):
    # Match the initialized storage to the later mounted object. Import no
    # allocator execution frames or CPU state from the constructor's caller.
    m,old = memory(source['blocks']),memory(c['blocks'])
    group = value(m,GROUPS+16)
    assert value(m,group+0x14,4)==value(old,group+0x14,4)+len(locks.RW_OFFSETS)
    assert value(m,group+0x10,4)==value(old,group+0x10,4)+1+len(locks.MUTEX_OFFSETS)
    assert value(m,VOLUME+0xd0)==value(old,VOLUME+0xd0)
    assert value(m,VOLUME+0xc0)==value(m,VOLUME+0x38)==construct.HEADER
    assert value(m,fsync.LOCK+8)==0x420000 and value(old,fsync.LOCK+8)==0
    assert value(m,construct.HEADER+0x108)==1
    used = [construct.HEADER,construct.CONTAINER,locks.SPINGROUP]
    used += [value(m,VOLUME+i) for i in (0x2090,0x20a8,0x2100,0x2118,0x2120)]
    for p in used:
        item = dict(region(source['blocks'],p))
        assert all(p+i not in old for i in range(len(item['data'])//2))
        c['blocks'].append(item)
    block = region(c['blocks'],VOLUME)
    merged = bytearray.fromhex(block['data'])
    data = bytes.fromhex(region(source['blocks'],VOLUME)['data'])
    for i in range(0,len(data),8):
        # The mount publishes its own +380 after the constructor clears it.
        if any(merged[i:i+8]):
            assert not any(data[i:i+8]) or merged[i:i+8]==data[i:i+8],hex(i)
        else:
            merged[i:i+8] = data[i:i+8]
    block['data'] = merged.hex()
    region(c['blocks'],group)['data'] = region(source['blocks'],group)['data']
    ctor.add(c,GROUPS+24,8)
    put(c,GROUPS+24,locks.SPINGROUP)
    for addr in (B+0xae14de0,B+0xaba38a8):
        assert value(m,addr)==2704
        put(c,addr,value(old,addr)+value(m,addr))
    c.update(volume_source=f'construct/{actor}.json.gz',volume_accounting_added=2704,
             downstream_entry='VNOP_FSYNC from the mounted empty file')


def run(args):
    root = args.output
    root.mkdir(parents=True,exist_ok=True)
    k = KC(args.kernel)
    words = select.source(k,root,construct.SPANS+locks.SPANS+fsync.SPANS)
    mounted = {a:fsync.initial(args.parent,a) for a in ACTORS}
    cases = {a:inputs(c) for a,c in mounted.items()}
    with TemporaryDirectory() as temp:
        so = Path(temp)/'volume-start.so'
        units = ('apfs_volume_start','apfs_volume_construct','apfs_volume_locks',
                 'apfs_fsnode_initialize','../typed_heap/iomalloc_allocator')
        subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror','-O2','-fPIC','-shared',
                        *[str(HERE/(u+'.c')) for u in units],'-o',str(so)],check=True)
        lib = C.CDLL(str(so.resolve()))
        execute = caller.joined_reference(words,lib.apfs_volume_start_reference)
        results = {}
        folder = root/'construct'
        folder.mkdir(exist_ok=True)
        for a,c in cases.items():
            c.update(return_sentinel=locks.END)
            select.compressed(folder/f'{a}-input.json.gz',c)
            results[a] = select.prior.raw(c,*words) if a=='target' else execute(lib,c)
            select.compressed(folder/f'{a}.json.gz',results[a])
        t,g = results['target'],results['C']
        _,count = select.compare_memory(t,g,(construct.STACK,construct.SP-0x40))
        assert t['stop']==g['stop']==locks.END and not t['strict']
        assert t['frame']['sp']==g['frame']['sp']==construct.SP-0x40
        assert t['frame']['x'][19:]==g['frame']['x'][19:]
        for a in ACTORS:
            transfer(mounted[a],results[a],a)
        sync_lib = fsync.source.lookup_library(Path(temp))
        sync_lib.apfs_fsync_reference.argtypes = [C.POINTER(Bus),U,U,U,C.c_uint,C.POINTER(Result)]
        pair = fsync.sync(root,mounted,words,sync_lib,
            dict(private_end=fsync.SP,retired_stack=(fsync.SP,ctor.STACK+0x4000)))
        for a,row in pair.items():
            assert value(memory(row['blocks']),fsync.LOCK+8)==value(memory(results[a]['blocks']),fsync.LOCK+8)
        save(root/'checks.json',dict(words=t['instructions'],accesses=count,stop=hex(locks.END),
             fsync_result=pair['C']['result']['value'],fsync_return=hex(fsync.RETURN),
             xfer='constructor storage and counters into existing mounted fixture',
             volume_lock=hex(fsync.LOCK),native_inventory=False))


if __name__=='__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-vnode-pressure/local')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-volume-sync')
    run(p.parse_args())
