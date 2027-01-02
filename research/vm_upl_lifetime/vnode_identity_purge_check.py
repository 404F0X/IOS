"""Real namecache lock startup, vclean and removal from the shared string table."""
import argparse
import copy
from pathlib import Path
from types import SimpleNamespace

import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
import apfs_reclaim_record_check as record
import vfs_string_cache_check as strings
from apfs_hash_setup_check import ACTORS, B, KC, LIVE
from apfs_name_select_check import SOURCE, THREAD, ctor, load, memory, put, save, value
from apfs_query_publish_check import resume
from vnode_mount_handoff_check import VP
from vnode_ops_initialize_check import format8_members, section

SP = record.reclaim.SP
LOCK,GROUP,DESC = B+0xabec3c8,B+0xab4196c,B+0xac6a168
END = B+0x819fd6c
SPANS = [(0x819fd4c,0x819fd6c),(0x818937c,0x81893cc),(0x8189484,0x818967c),
         (0x818985c,0x818987c),(0x818a0f0,0x818a324),(0x802dc10,0x802dcbc),
         (0x802dcbc,0x802dd54),(0x802e72c,0x802e8ac),(0x802ca00,0x802cbc0),
         (0x808d49c,0x808d540),(0x87303b4,0x873043c)]


def startup(k,out):
    base = B+0x7004000
    fix = format8_members(SimpleNamespace(data=k.raw,read=lambda a,n:k.raw[a-base:a-base+n]))
    fields = [B+0xac720f8,B+0xac72100,DESC,DESC+8]
    targets = [fix[a]['target'] for a in fields]
    assert targets==[B+0x87303b4,DESC,LOCK,GROUP]
    blocks = []
    for addr,n in [(DESC+16,8),(GROUP,24),(LOCK,16),(B+0x79d1cc0,4)]:
        raw,proof = section(k,addr,n)
        blocks.append(dict(address=addr,data=raw.hex(),source=proof))
    assert not int(blocks[0]['data'],16)
    blocks.append(dict(address=DESC,data=b''.join(p.to_bytes(8,'little') for p in targets[2:]).hex()))
    save(out/'declarations.json',dict(startup=[dict(address=a,fixup=fix[a]) for a in fields],
                                      sections=blocks))
    return blocks


def initial(parent,actor):
    c = resume(parent,actor,record.RETURN,SP)
    m = memory(c['blocks'])
    if actor=='C':
        c['registers'][20] = value(m,SP+0x28)
    assert c['registers'][0]==0 and c['registers'][20]==SOURCE
    assert value(m,SOURCE+0xe0)==0 and value(m,SOURCE+0xb8)==strings.BUFFER
    return c


def reference(lib,c):
    return strings.reference(lib,c,strings.State())


def init_lock(args,k,cases,words,lib):
    blocks = startup(k,args.output)
    init = copy.deepcopy(cases)
    for c in init.values():
        cells = memory(c['blocks'])
        for b in blocks:
            assert not any(b['address']+i in cells for i in range(len(b['data'])//2))
        c['blocks'].extend(blocks)
        c.update(entry=B+0x87303b4,explicit_bootstrap='namecache startup descriptor')
        c['registers'][0],c['registers'][30] = DESC,ctor.END
    pair,m = outer.stage(args.output,'startup',init,words,lib,reference,ctor.END,
                         private_end=SP,retired_stack=(SP,ctor.STACK+0x4000))
    assert value(m,LOCK)==0x33000000 and value(m,LOCK+8)==0x420000
    assert value(m,GROUP+0x14,4)==1
    for a,c in cases.items():
        c.update(blocks=pair[a]['blocks'],explicit_bootstrap=init[a]['explicit_bootstrap'])


def purge(args,cases,name,lib,words):
    if name=='shared':
        for c in cases.values():
            put(c,strings.ENTRY+0x1c,2,4)
            c.update(explicit_second_name_reference=True)
    before = memory(cases['C']['blocks'])
    pair,m = outer.stage(args.output,name,cases,words,lib,reference,END,private_end=SP,
                         retired_stack=(SP,ctor.STACK+0x4000))
    assert pair['target']['frame']['sp']==SP and value(m,SOURCE+0xb8)==0
    assert value(m,THREAD+0x204,4)==value(m,THREAD+0x1a8,4)==0
    assert value(m,LOCK+8)==value(m,strings.LOCK+8)==0x420000
    s = pair['C']['state']
    entry = strings.ENTRY
    bucket = value(before,entry+8)
    assert s['bucket']==bucket and value(before,bucket)==entry
    n = value(before,entry+0x18,4)-1
    data = value(before,strings.BUFFER,n).to_bytes(n,'little')
    assert s['hash']==strings.scalar_hash(data) and s['length']==n
    other = strings.ENTRY+0x100
    assert value(m,VP+0xb8)==value(m,other+0x10)==strings.BUFFER+0x100
    assert value(m,other,32)==value(before,other,32) and value(m,value(m,other+8))==other
    zone = value(m,B+0x7a66f20)
    stats,cache = value(m,zone+8),value(m,zone+0x40)
    assert value(m,stats)==64 and value(before,B+0xabec7e8,4)==2
    if name=='shared':
        assert value(m,bucket)==entry and value(m,entry+0x1c,4)==1
        assert value(m,stats+8)==value(m,cache+6,2)==0 and value(m,B+0xabec7e8,4)==2
    else:
        assert value(m,bucket)==value(m,entry+0x1c,4)==0 and value(m,B+0xabec7e8,4)==1
        assert value(m,stats+8)==32 and value(m,cache+6,2)==1
        assert value(m,value(m,cache+0x10))==entry and value(m,entry+0x10)==strings.BUFFER


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    k = KC(args.kernel)
    words = select.source(k,args.output,SPANS)
    lib = strings.build(args.output)
    cases = {a:initial(args.parent,a) for a in ACTORS}
    outer.stage(args.output,'inherited',cases,words,lib,reference,B+0x802dc30,
                missing=(LOCK+10,2),private_end=SP,retired_stack=(SP,ctor.STACK+0x4000))
    init_lock(args,k,cases,words,lib)
    for name in ('ordinary','shared'):
        purge(args,cases,name,lib,words)


if __name__=='__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-reclaim-record/returned')
    p.add_argument('--output',type=Path,default=LIVE/'vnode-identity-purge')
    run(p.parse_args())
