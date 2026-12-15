"""Run inode iteration and a named-stream search on the same variable-key leaf."""
import argparse
from pathlib import Path
import struct

import apfs_inode_read_check as inode
import apfs_query_check as query
import apfs_query_leaf_check as leaf
import apfs_name_select_check as select
import apfs_shared_lookup_check as lookup
from apfs_hash_setup_check import ACTORS, B, KC, LIVE
from apfs_name_select_check import INODE, load, memory, put, save, value
from apfs_query_decode_check import declare

KEY = struct.pack('<QH',(4<<60)|0x12345,23)+b'com.apple.ResourceFork\0'
RESOURCE = leaf.KEYS+16
END = leaf.NODE+4096-40


def mixed_leaf(c,k):
    inode.inode_leaf(c,k)
    declare(c,k,B+0xa7a0604,4)
    # Keep all three inode values. Insert the xattr between the second and
    # third keys in OID order, growing the value area down from the footer.
    m = memory(c['blocks'])
    last_key = value(m,RESOURCE)
    last_value = value(m,leaf.TOC+20,4)
    assert last_key==(3<<60)|0x12346
    next_key = 16+((len(KEY)+7)&~7)
    used = 3*96+((len(leaf.STREAM_RECORD)+7)&~7)
    entry = struct.pack('<HHHH',16,len(KEY),used,len(leaf.STREAM_RECORD))
    put(c,leaf.TOC+16,int.from_bytes(entry,'little'))
    put(c,leaf.TOC+24,next_key,2)
    put(c,leaf.TOC+26,8,2)
    put(c,leaf.TOC+28,last_value,4)
    put(c,RESOURCE,int.from_bytes(KEY,'little'),len(KEY))
    put(c,leaf.KEYS+next_key,last_key)
    put(c,END-used,int.from_bytes(leaf.STREAM_RECORD,'little'),len(leaf.STREAM_RECORD))
    put(c,leaf.NODE+0x24,4,4)
    put(c,leaf.NODE+0x2c,next_key+8,2)
    put(c,leaf.NODE+0x2e,END-used-leaf.KEYS-next_key-8,2)
    c['inode_fixture'] = 'three ordinary inodes plus one ResourceFork for OID 0x12345'


def adjacent(args,words,lib,records,*,record_parent=None):
    cases,x = inode.continuation(args,'decode',inode.NEXT,inode.ITER)
    x[19:30] = load((record_parent or args.output)/'record/C-input.json.gz')['registers'][19:30]
    pair,m = inode.stage(args,'adjacent',cases,words,lib,inode.CALLBACK,inode.ITEM_PCS)
    call = pair['C']['result']['pending']
    assert call['arguments'][:5]==pair['target']['frame']['x'][:5]
    key,n,body,size,ctx = call['arguments'][:5]
    assert (key,n,size,ctx)==(RESOURCE,len(KEY),len(leaf.STREAM_RECORD),inode.CONTEXT)
    assert value(m,body,size)==int.from_bytes(leaf.STREAM_RECORD,'little')
    assert value(m,ctx+8)==INODE and value(m,ctx+0x1c,4)==0
    attribute(args,words,records)


def attribute(args,words,records):
    call = load(args.output/'adjacent/C.json.gz')['result']['pending']
    key,ctx = call['arguments'][0],call['arguments'][4]
    cases,x = inode.continuation(args,'adjacent',inode.CALLBACK,inode.ITER)
    x[:5] = call['arguments'][:5]
    x[27],x[28],x[30] = 2,key,call['return_pc']
    assert x[19:31]==cases['target']['registers'][19:31]
    pcs = (0xa7a0c7c,0xa7a0c80,0xa7a0c94,0xa7a0ce0,0xa7a0cf4,0xa7a0cfc,0xa7a0d00)
    pair,m = inode.stage(args,'attribute',cases,words,records,inode.NEXT,pcs,ref=inode.reference)
    assert pair['target']['frame']['x'][0]==pair['C']['result']['value']==2
    assert value(m,ctx+8)==INODE and value(m,ctx+0x1c,4)==1


def scan(args,k,lib):
    inode.walk(args,k,lib,scratch_parent=args.parent/'scratch',leaf_builder=mixed_leaf)
    words = inode.record_words(args,k)
    records = inode.build_records(args.output)
    inode.dispatch(args,words,lib)
    inode.decode(args,k,words,lib,records)
    adjacent(args,words,lib,records)
    inode.release(args,k,words,lib,decoded_from='attribute')
    inode.finish(args,k,words,records)


def named(args,k,lib):
    out = args.output/'named'
    out.mkdir(exist_ok=True)
    cases = {}
    for a in ACTORS:
        row = load(args.output/'finish'/f'{a}.json.gz')
        m = memory(row['blocks'])
        control = memory(load(args.parent/'finish'/f'{a}.json.gz')['blocks'])
        assert value(m,INODE+0x98)^value(control,INODE+0x98)==1<<33
        assert value(m,INODE+0x98)&(1<<33)==0
        # Both requests retain their own stacks and lock acquisitions. Carry
        # the completed scan's actual leaf bytes into the named lookup ABI.
        c = load(args.named/f'{a}-input.json.gz')
        old = memory(c['blocks'])
        assert c['entry']==leaf.SEARCH and c['registers'][:3]==[leaf.ROOT,leaf.WORK,len(KEY)]
        for off in (8,0xc0,0xc8,0xd0,0xd8,0x100):
            assert value(m,leaf.ROOT+off)==value(old,leaf.ROOT+off)
        page = next(b for b in row['blocks'] if b['address']==leaf.NODE)
        assert len(page['data'])==8192
        prior = next(b for b in c['blocks'] if b['address']==leaf.NODE)
        prior['data'] = page['data']
        c.update(leaf_input=str(args.output/'finish'),native_tree=False)
        declare(c,k,B+0xa7a0600,4)
        cases[a] = c
    words = select.source(k,out,inode.WALK)
    pair,m = query.stage(out,'present',cases,words,lib,leaf.RETURN,stack=(0xa7d9e24,0xa7d9e3c))
    assert value(m,leaf.SEARCH_SP+0x44,4)==2 and value(m,leaf.SEARCH_SP+0x40,4)==1
    leaf.read_hit(out,cases,pair,words,lib,success_only=True)
    save(out/'checks.json',dict(oid=0x12345,inode_index=1,attribute_index=2,
         callback_result=2,inode_errno=0,attribute_seen=True,key_size=len(KEY),
         value_size=len(leaf.STREAM_RECORD),shared_leaf=True,shared_caller=False))


def mounted(args,k,*,expect_absent):
    ordinary = argparse.Namespace(output=args.output,request=args.request,parent=args.output/'finish',
                                  table=LIVE/'vfs-string-cache/table')
    inode.ordinary(ordinary,k)
    lookup.shared.begin(args,k,first=args.output/'replace',expect_absent=expect_absent)
    if expect_absent:
        return
    lookup.allocate(lookup.stage_args(args,'first/miss','stream'))
    stream_name(args)
    stream = argparse.Namespace(kernel=args.kernel,output=args.output/'stream')
    lookup.key.run(lookup.stage_args(stream,'name/inner-call','key'))
    lookup.read_tree(stream)
    lookup.read_record(stream)
    resource(stream)


def resource(stream,*,destination=None):
    stream.source_map = lookup.vnode.fmt.SOURCE_MAP
    stream.ops = LIVE.parent/'vfs-vnode-ops-initialize'
    lookup.create_resource(stream,destination=destination)


def stream_name(args):
    lookup.name.run(lookup.stage_args(args,'stream/empty','stream/name',
                                      constructor=LIVE.parent/'apfs-fsnode-initialize'))


def present_variant(args,k,lib):
    present = argparse.Namespace(output=args.output/'present',request=args.request,kernel=args.kernel)
    present.output.mkdir(exist_ok=True)
    cases,_ = inode.continuation(args,'allocate',inode.DECODE,inode.ITER-0xb0)
    # The first load of the on-leaf internal flags is A79FD24. Branch before
    # that load and let the decoder, vnode publication and lookup consume it.
    field = END-2*96+0x30
    for a,c in cases.items():
        for stage in ('walk','search','dispatch','record','allocate'):
            old = load(args.output/stage/f'{a}.json.gz')
            assert all(addr+n<=field or addr>=field+8 for _,_,addr,n,_ in old['accesses'])
        assert value(memory(c['blocks']),field)==0x8000
        put(c,field,0x4000)
        c.update(internal_flags_input=0x4000,allocation_origin=str(args.output/'allocate'))
    words = inode.record_words(present,k)
    records = inode.build_records(present.output)
    inode.decode_allocated(present,words,records,cases=cases)
    adjacent(present,words,lib,records,record_parent=args.output)
    inode.release(present,k,words,lib,decoded_from='attribute')
    inode.finish(present,k,words,records)
    mounted(present,k,expect_absent=False)


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--parent',type=Path,default=LIVE/'apfs-inode-stock')
    parser.add_argument('--request',type=Path,default=LIVE/'apfs-inode-read/request')
    parser.add_argument('--named',type=Path,default=LIVE/'apfs-shared-stock/leaf/present')
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-mixed-leaf')
    parser.add_argument('--resume-stream',type=Path,help='resume at a saved stream/publish/publish via its stream directory')
    args = parser.parse_args()
    if args.resume_stream:
        stream = argparse.Namespace(kernel=args.kernel,output=args.resume_stream)
        resource(stream,destination=args.output/'resource')
        raise SystemExit(0)
    args.output.mkdir(parents=True,exist_ok=True)
    k = KC(args.kernel)
    lib = query.build(args.output)
    scan(args,k,lib)
    named(args,k,lib)
    mounted(args,k,expect_absent=True)
    present_variant(args,k,lib)
