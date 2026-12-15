"""Release the four I/O references produced by the two mounted APFS lookups."""
import argparse
import ctypes as C
from pathlib import Path

import apfs_empty_vnode_check as empty
import apfs_inode_miss_check as miss
import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
import apfs_query_hit_check as hit
import apfs_source_create_check as source
from apfs_hash_setup_check import ACTORS, B, Bus, KC, LIVE, Result, U
from apfs_name_select_check import INODE, SOURCE, THREAD, ctor, load, memory, prepare, put, save, value
from apfs_query_publish_check import resume

PUT = B+0x81a1b24
FREE_LIST, FREE_COUNT, REUSABLE = B+0xab86a38,B+0xab9a400,B+0xab86a10
DEAD_LOW = B+0xab86a18
SP = source.SLOT
# The ordinary lookup already returned past the earlier named-stream frames.
# Only pre-existing differences untouched by both functions may be retired.
RETIRED = (SP,ctor.STACK+0x4000)
SPANS = miss.PUT_CODE+[(0x81a1b24,0x81a1b8c),(0x819e678,0x819e6b0),
                       (0x819e354,0x819e360),(0x819f448,0x819f474),
                       (0x819f5f8,0x819f690),(0x802ca00,0x802cb98)]


def initial(parent,a):
    c = resume(parent,a,ctor.END,SP)
    m = memory(c['blocks'])
    assert value(m,SOURCE+0x64,4)==value(m,hit.VP+0x64,4)==2
    assert value(m,B+0xab9a3f0)==value(m,B+0xaba0e84,4)==2
    # vntblinit initializes these fields before the first vnode is allocated.
    # Their bytes were not needed by the earlier empty-pool paths.
    for addr,size in [(FREE_LIST,16),(FREE_COUNT,8),(REUSABLE,8),(DEAD_LOW,4)]:
        ctor.add(c,addr,size)
    put(c,FREE_LIST+8,FREE_LIST)
    put(c,DEAD_LOW,min(value(m,B+0xaba0e84,4)//100,300),4)
    c.update(queue_input='empty vnode_free_list, desiredvnodes=2, no waiting thread')
    return c


def locked_reference(lib,c):
    def component(bus):
        r = Result()
        status = lib.apfs_vnode_put_locked_reference(C.byref(bus),(U*31)(*c['registers']),
                                                     c['caller_return'],7,C.byref(r))
        assert status==r.status
        return r
    return prepare.reference(lib,c,component=component)


def check_queue(m,queue):
    assert value(m,FREE_COUNT)==value(m,REUSABLE)==len(queue)
    assert value(m,miss.DEAD)==value(m,miss.DEAD_COUNT)==value(m,miss.LIST_LOCK)==0
    link = FREE_LIST
    for vp in queue:
        assert value(m,link)==vp and value(m,vp+0x18)==link
        link = vp+0x10
    assert value(m,link)==0 and value(m,FREE_LIST+8)==link
    for vp in (SOURCE,hit.VP):
        if vp not in queue:
            assert value(m,vp+0x18)==0xdeadb and value(m,vp+0x10)==0


def check_mount(m,counts):
    assert value(m,hit.MP+0x10,4)==2 and value(m,hit.MP+0x40)==hit.VP
    assert value(m,hit.VP+0x20)==SOURCE and value(m,SOURCE+0x20)==0
    assert value(m,source.bucket(m))==hit.NODE and value(m,hit.NODE+0x10)==INODE
    assert value(m,THREAD+0x1a8,4)==value(m,THREAD+0x204,4)==0
    for vp,node,vid,size in [(SOURCE,INODE,999999958,0),(hit.VP,hit.NODE,1041,65539)]:
        assert value(m,vp+0x64,4)==counts[vp] and value(m,vp+0xb4,4)==1
        assert value(m,vp+8)==0 and value(m,vp+0x74,4)==vid
        assert value(m,vp+0xe0)==node and value(m,node+0x20)==vp
        ubc = value(m,vp+0x78)
        assert value(m,ubc+0x10)==vp and value(m,ubc+0x20)==size
    assert value(m,hit.data.ACCOUNT)==10264


def release(out,cases,words,lookup,locked,name,vp):
    holds = value(memory(cases['target']['blocks']),vp+0xb4,4)
    for c in cases.values():
        c.update(entry=PUT,sp=SP,caller_return=ctor.END)
        c['registers'][0],c['registers'][30] = vp,ctor.END
    saved = cases['target']['registers'][19:31]
    assert cases['C']['registers'][19:31]==saved
    prefix = ({pc:w for pc,w in words[0].items() if pc!=miss.LOCKED},words[1])
    pair,m = outer.stage(out,name+'-lock',cases,prefix,lookup,source.lookup_reference,
                         miss.LOCKED,private_end=SP,pending=True,retired_stack=RETIRED)
    assert value(m,vp+0xb4,4)==holds+1 and value(m,THREAD+0x1a8,4)==1
    assert value(m,vp+8)==value(m,THREAD+0x4a0,4)|0x30000000
    for a,c in cases.items():
        row = pair[a]
        c.update(entry=miss.LOCKED,sp=SP-0x60,blocks=row['blocks'])
        if a=='target':
            f = row['frame']
            assert f['sp']==c['sp']
            c.update(registers=f['x'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
        else:
            call = row['result']['pending']
            c['registers'][:2] = call['arguments'][:2]
            c['registers'][30] = call['return_pc']
        assert c['registers'][:2]==[vp,0] and c['registers'][30]==B+0x81a1b8c
    pair,m = outer.stage(out,name,cases,words,locked,locked_reference,ctor.END,
                         private_end=SP,retired_stack=RETIRED)
    f = pair['target']['frame']
    assert f['sp']==SP and f['x'][0]==pair['C']['result']['value']==0
    assert f['x'][19:31]==saved and pair['C']['result']['returned']
    for a,c in cases.items():
        c.update(blocks=pair[a]['blocks'],sp=SP)
        if a=='target':
            c.update(registers=f['x'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
        else:
            c['registers'][0] = pair[a]['result']['value']
            c['registers'][30] = c['caller_return']
    return m


def run(args):
    out = args.output
    out.mkdir(parents=True,exist_ok=True)
    cases = {a:initial(args.parent,a) for a in ACTORS}
    k = KC(args.kernel)
    words = select.source(k,out,SPANS)
    lookup = source.lookup_library(out)
    locked = empty.build(out)
    locked.apfs_vnode_put_locked_reference.argtypes = [
        C.POINTER(Bus),C.POINTER(U),U,C.c_uint,C.POINTER(Result)]
    queue,history = [],[]
    counts = {SOURCE:2,hit.VP:2}
    for name,vp in [('ordinary-hit',SOURCE),('resource-hit',hit.VP),
                    ('resource-last',hit.VP),('ordinary-last',SOURCE)]:
        m = release(out,cases,words,lookup,locked,name,vp)
        counts[vp] -= 1
        if not counts[vp]:
            queue.append(vp)
        check_queue(m,queue)
        check_mount(m,counts)
        history.append(dict(step=name,ordinary=counts[SOURCE],resource=counts[hit.VP],
                            free=value(m,FREE_COUNT),reusable=value(m,REUSABLE)))
    save(out/'checks.json',dict(origin=str(args.parent),history=history,
         queue=[hex(vp) for vp in queue],dead=value(m,miss.DEAD_COUNT),
         mount_count=value(m,hit.MP+0x10,4),apfs_bytes=value(m,hit.data.ACCOUNT),
         explicit_put_calls=True,native_pool=False))


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--parent',type=Path,default=LIVE/'apfs-mixed-resource/resource/ordinary')
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-mounted-put')
    run(parser.parse_args())
