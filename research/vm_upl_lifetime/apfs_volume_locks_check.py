"""Continue each actor's real-APSB volume constructor into all ordinary locks."""
import argparse
import ctypes as C
from pathlib import Path
import subprocess

import apfs_name_select_check as select
import apfs_resource_caller_check as caller
import apfs_volume_construct_check as construct
from apfs_hash_setup_check import LIVE
from apfs_name_select_check import B, KC, ctor, load, memory, put, save, value
from vnode_ops_initialize_check import section

HERE = Path(__file__).resolve().parent
ENTRY, END = B+0xa7cba98, B+0xa7cbd9c
RWGROUP, SPINGROUP, ATTR = [B+p for p in (0x19d00000,0x19d00100,0x19d00200)]
SPANS = [(0xa7cba98,0xa7cbd9c),(0x802bbfc,0x802bc50),
         (0x802d334,0x802d3b4),(0x8156680,0x81566d4)]
MUTEX_OFFSETS = [0x1f48,0x1f58,0x2080,0x2098,0x1f68,0x1f78,0x1f88,
                 0x1fb8,0x1f98,0x1fa8,0x1f38,0x2070,0x1fc8,0x21c8,
                 0x2248,0x800,0x1e40,0x1ec8,0x1ed8,0x318,0x330]
RW_OFFSETS = [0x1fd8,0x2048,0x1fe8,0x2210,0x22a8,0x1e30,0x1eb8,
              0x1ff8,0x2010,0x2020,0x2038,0x2268,0x2278]


def build(out):
    so = out/'locks.so'
    subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
                    str(HERE/'apfs_volume_locks.c'),str(HERE/'apfs_fsnode_initialize.c'),
                    '-o',str(so)],check=True)
    return C.CDLL(str(so.resolve()))


def inputs(parent,actor,k):
    c = load(parent/'input.json.gz')
    old = load(parent/f'{actor}.json.gz')
    f = old['frame']
    assert old['stop']==ENTRY and not old['status'] and not old['strict']
    c.update(entry=ENTRY,return_sentinel=END,registers=f['x'],sp=f['sp'],blocks=old['blocks'],
             initial_q=f.get('q',c['initial_q']),initial_nzcv=f.get('nzcv',c['initial_nzcv']>>28)<<28,
             parent_actor=actor,parent_output=str(parent/f'{actor}.json.gz'))
    for a,n in [(B+0xae14cf0,16),(RWGROUP,0x20),(SPINGROUP,0x20),(ATTR,4)]:
        ctor.add(c,a,n)
    for a,v,n in [(B+0xae14cf0,RWGROUP,8),(B+0xae14cf8,SPINGROUP,8),(B+0xae14ce0,ATTR,8),
                  (RWGROUP,1,4),(SPINGROUP,1,4),(ATTR,0x10000,4)]:
        put(c,a,v,n)
    raw,proof = section(k,B+0x700da10,8)
    c['blocks'].append(dict(address=B+0x700da10,data=raw.hex(),source=proof))
    c.update(explicit_lock_inputs=dict(rw_group=RWGROUP,spin_group=SPINGROUP,attributes=ATTR,
                                      attribute_bits=0x10000,native_groups=False),
             private_stack=[construct.STACK,c['sp']])
    c['provenance'] += ['Own predecessor actor RAM and live constructor frame at A7CBA98.',
                        'New explicit software rw/spin groups and attributes; rw tag comes from original image.']
    return c


def compare(cases,pair):
    t,g = pair['target'],pair['C']
    cells,count = select.compare_memory(t,g,(construct.STACK,cases['target']['sp']))
    assert t['stop']==g['stop']==END and t['status']==g['status']==0
    assert not t['strict'] and not g['strict']
    assert t['frame']['sp']==g['frame']['sp']==cases['target']['sp']
    assert t['frame']['x'][19:]==g['frame']['x'][19:]
    assert t['frame']['x'][:3]==g['frame']['x'][:3]
    assert t['frame']['x'][0]==construct.VOLUME+0x2180
    for offset in MUTEX_OFFSETS:
        assert value(cells,construct.VOLUME+offset,4)==0x22000000
        assert value(cells,construct.VOLUME+offset+8)==0
    tag = value(cells,B+0x700da10)
    for offset in RW_OFFSETS:
        assert value(cells,construct.VOLUME+offset)==tag
        assert value(cells,construct.VOLUME+offset+8,2)==0
        assert value(cells,construct.VOLUME+offset+0xa,2)==0x40
        assert value(cells,construct.VOLUME+offset+0xc,4)==0
    assert value(cells,construct.GROUP+0x10,4)==1+len(MUTEX_OFFSETS)
    assert value(cells,RWGROUP+0x14,4)==len(RW_OFFSETS)
    assert value(cells,SPINGROUP+8,4)==1
    assert value(cells,construct.VOLUME+0x3e8)==0 and value(cells,construct.VOLUME+0x3f0)==0x11
    assert value(cells,construct.VOLUME+0x2230)==construct.VOLUME+0x2228
    assert value(cells,construct.VOLUME+0xc0)==construct.HEADER
    assert value(cells,construct.HEADER+0x108)==1
    assert value(cells,B+0xae14de0)==value(cells,B+0xaba38a8)==2704
    return count


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-volume-construct/success')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-volume-locks')
    args = p.parse_args()
    out = args.output
    out.mkdir(parents=True,exist_ok=True)
    k = KC(args.kernel)
    words = select.source(k,out,SPANS)
    lib = build(out)
    execute = caller.joined_reference(words,lib.apfs_volume_locks_reference)
    folder = out/'success'
    folder.mkdir(exist_ok=True)
    cases = {a:inputs(args.parent,a,k) for a in ('target','C')}
    pair = {}
    for actor,c in cases.items():
        select.compressed(folder/f'{actor}-input.json.gz',c)
        pair[actor] = select.prior.raw(c,*words) if actor=='target' else execute(lib,c)
        select.compressed(folder/f'{actor}.json.gz',pair[actor])
    count = compare(cases,pair)
    result = dict(status='PASS_APFS_VOLUME_LOCKS',parent=str(args.parent),stop=hex(END),
                  instructions=pair['target']['instructions'],ordered_accesses=count,
                  initialized=dict(mutexes=len(MUTEX_OFFSETS),rwlocks=len(RW_OFFSETS),spinlocks=1),
                  native_groups=False,rwlock_backend='apfs_fsnode_initialize_reference(802D334)',
                  success_outputs=[str(folder/f'{a}.json.gz') for a in ('target','C')],
                  unsupported=['A7CBD9C and subsequent constructor calls','Slow lock-group reference'])
    save(out/'checks.json',result)
    print(result)


if __name__=='__main__':
    main()
