"""Single input for the two shared data-zone allocations and live VFS return."""
import argparse
from pathlib import Path
from tempfile import TemporaryDirectory

import apfs_query_cache_check as cache
import apfs_query_stream_check as stream
import apfs_resource_initialize_check as init
from apfs_name_select_check import B, INODE, SOURCE, THREAD, ctor, load, memory, put, save, value
from apfs_resource_caller_check import ACTORS, LIVE, VP, MP, lookup_path, outer, select
from apfs_resource_initialize_check import INNER, caller, fmt, mount, vnode

END = stream.LINK


def inputs(parent,a):
    c = load(parent/'mount'/f'{a}-input.json.gz')
    # The APFS xfield and the later VFS buffer share a single LIFO magazine.
    # Stock both before entry, leaving its first pop at the existing address.
    cells = memory(c['blocks'])
    for i,addr in enumerate((cache.FORK_ENTRY,cache.FORK_BUFFER)):
        base = cache.BASE+0x1000*i
        slots = value(cells,base+0x108)
        assert value(cells,base+0x104,2)==i and value(cells,base)==32
        if i:
            assert value(cells,slots)==lookup_path.name.NAME_DATA
            put(c,slots+8,value(cells,slots))
        ctor.add(c,addr,32)
        put(c,slots,addr)
        put(c,base+0x104,i+1,2)
    c.update(shared_name_inventory=True,initial_name_slots=2)
    return c


def original(c,words,decoded,code,ops):
    # Inventory changes the first APFS allocation, so all original legs
    # start from this input or the preceding original frame and memory.
    parts = []
    current = dict(c)
    def leg(end,runner):
        current.update(return_sentinel=end)
        row = runner(current)
        assert row['stop']==end and not row.get('strict'),(hex(row['stop']),row.get('strict'))
        f = row['frame']
        current.update(entry=end,registers=f['x'],sp=f['sp'],initial_q=f['q'],
                       initial_nzcv=f['nzcv']<<28,blocks=row['blocks'])
        parts.append(row)
    def plain(case):
        return select.prior.raw(case,words,decoded)
    def clear(case):
        return lookup_path.query.free.zva_original(case,words,decoded,end=case['return_sentinel'])
    leg(lookup_path.query.ENTRY,plain)
    leg(lookup_path.query.FOUND,clear)
    leg(lookup_path.decode.END,plain)
    leg(fmt.ENTRY,clear)
    scratch = current['registers'][0]
    assert scratch==c['reused_scratch']
    # The original uses its live register file including all volatile values.
    current.update(stop_pc=select.WRITEBACK,writable=[[scratch,scratch+1024],[ctor.STACK,INNER]])
    leg(select.WRITEBACK,lambda case:fmt.original(case,code,ops))
    formatted = parts[-1]
    format_events = formatted['architecture_events']
    formatted['architecture_events'] = [dict(kind=fmt.architecture_kind(w),pc=pc,operand=ptr,value=v)
                                       for pc,w,ptr,modifier,v in format_events]
    leg(END,plain)
    result = dict(parts[-1],segments=[r['instructions'] for r in parts],
                  initial_frame=parts[0]['initial_frame'],format_events=format_events)
    result['instructions'] = sum(result['segments'])
    for field in ('trace','accesses','architecture_events'):
        result[field] = [item for row in parts for item in row[field]]
    return result


def check(pair,cases):
    f = pair['target']['frame']
    assert f['sp']==INNER and f['x'][26:29]==[VP,vnode.data.RECORD,ctor.NODE]
    for a,row in pair.items():
        x,m = row['frame']['x'],memory(row['blocks'])
        assert row['frame']['sp']==INNER and x[19:]==f['x'][19:] and x[:2]==[VP,25]
        assert value(m,ctor.NODE+0x20)==VP and value(m,VP+0xe0)==ctor.NODE
        assert value(m,VP+0x72,2)==25 and value(m,VP+0xd8)==MP
        assert value(m,INNER+0xa0)==value(m,ctor.SP+0x38)==0
        assert value(m,INNER+0x30)==ctor.NODE+0xa0
        assert value(m,VP+0xb8)==value(m,cache.FORK_ENTRY+16)==cache.FORK_BUFFER
        assert value(m,cache.FORK_ENTRY+28,4)==1 and value(m,cache.ENTRY+28,4)==1
        assert bytes(m[cache.FORK_BUFFER+j] for j in range(25))==vnode.EXPECTED+b'\0'
        assert value(m,cache.BASE)==64 and value(m,cache.BASE+0x1000)==96
        assert value(m,cache.BASE+0x1104,2)==0 and value(m,cache.BASE+0x1200,16)==0
        pops = [(addr,int.from_bytes(bytes.fromhex(data),'little'))
                for op,pc,addr,n,data in row['accesses']
                if op=='r' and pc==B+0x8088f2c and cache.BASE+0x1200<=addr<cache.BASE+0x1210]
        assert pops==[(cache.BASE+0x1208,lookup_path.name.NAME_DATA),(cache.BASE+0x1200,cache.FORK_BUFFER)]
        assert value(m,MP+0x40)==VP and value(m,VP+0x20)==SOURCE and value(m,MP+0x10,4)==2
        assert value(m,INODE+0x20)==SOURCE and value(m,THREAD+0x204,4)==2
        obj = cases[a]['ubc_inventory'][2]['storage']
        assert value(m,obj+0xac,4)&0x02000000
        mount.check_caller(m)


def growth_stock(c,k):
    put(c,cache.BUFFER_ZONE+0x30,1<<27,4)
    return stream.growth.stock_growth(k,c,lookup_path.name.NAME_DATA,24)


def size_original(parent,k,c,words,decoded):
    prefix = load(parent/'target.json.gz')
    assert prefix['stop']==END and not prefix['strict']
    f = prefix['frame']
    tail = dict(c,entry=END,sp=f['sp'],registers=f['x'],blocks=prefix['blocks'],
                initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
    before = memory(tail['blocks'])
    growth_stock(tail,k)
    initial = memory(c['blocks'])
    ready = memory(tail['blocks'])
    changed = {a for a,b in ready.items() if before.get(a)!=b}
    assert all(initial[a]==ready[a] for a in changed)
    assert not any(addr+i in changed for _,_,addr,n,_ in prefix['accesses'] for i in range(n))
    result = select.prior.raw(tail,words,decoded)
    result['segments'] = prefix['segments']+[result['instructions']]
    result['instructions'] += prefix['instructions']
    result['initial_frame'] = prefix['initial_frame']
    result['format_events'] = prefix['format_events']
    for field in ('trace','accesses','architecture_events'):
        result[field] = prefix[field]+result[field]
    return result


def check_size(pair,cases):
    f = pair['target']['frame']
    node,table,new = ctor.NODE,ctor.NODE+0x148,stream.growth.NEW_DATA
    assert f['sp']==INNER-0x70 and f['x'][8]==13
    for a,row in pair.items():
        m,x = memory(row['blocks']),row['frame']['x']
        assert x[:3]==f['x'][:3] and x[8:10]==f['x'][8:10] and x[19:]==f['x'][19:]
        assert row['frame']['sp']==f['sp']
        assert [value(m,table+i,2) for i in (0,2,4,6)]==[2,4,64,64]
        assert value(m,table+16)==new and value(m,stream.growth.STATS)==64
        assert bytes(m[new+i] for i in range(23))==b'com.apple.ResourceFork\0'
        assert bytes(m[new+24+i] for i in range(40))==vnode.data.STREAM[8:]
        assert value(m,cases[a]['growth_old_slot'])==lookup_path.name.NAME_DATA
        assert value(m,lookup_path.name.NAME_DATA,32)==0
        assert value(m,cache.BASE+0x1008)==32 and value(m,VP+0xb8)==cache.FORK_BUFFER
        assert value(m,stream.growth.named.release.IO_BYTES)==1104
        assert value(m,vnode.data.ACCOUNT)==cases[a]['mount_charge']+1623
        assert value(m,node+0x40)==0x13579 and value(m,node+0x20)==VP
        assert value(m,node+0xe0)==value(m,node+0xf8)==value(m,value(m,VP+0x78)+0x20)==65539
        mount.check_caller(m)
    assert pair['C']['result']['value']==13


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    with TemporaryDirectory() as tmp:
        k,library,code,ops,_ = fmt.build(args.kernel,args.source_map,Path(tmp))
        units = init.UNITS+('apfs_resource_mount','vnode_ubc_initialize','vnode_mount_associate',
                            '../vm_bootstrap/object_initialize','vfs_string_cache','vfs_name_copy')
        if args.stream:
            units += ('apfs_named_stream','apfs_resource_stream')
        lib = caller.build_continuous(Path(tmp),units,libraries=(library,))
        spans = caller.SPANS+lookup_path.key.SPANS+[(0x85ed4f4,0x85ed510),(0x8088eb0,0x8089050)]
        spans += lookup_path.query.SPANS+lookup_path.leaf.SPANS+[(0xa7a0388,0xa7a03e0)]
        spans += lookup_path.returns.SPANS+lookup_path.drop.SPANS+lookup_path.decode.SPANS
        spans += lookup_path.publish.SPANS+vnode.NAME+vnode.mount.PREFIX
        spans += mount.ubc.SPANS+mount.zone.SPANS+vnode.mount.TAIL
        spans += cache.SPANS+stream.complete.SPANS+stream.LINK_SPANS
        if args.stream:
            spans += stream.data.DATA+stream.growth.SPANS
        words,decoded = select.source(k,args.output,spans)
        extra,extra_ops,receipt = vnode.mount.associate.bind(k)
        words.update(extra)
        decoded.update(extra_ops)
        save(args.output/'insmntque-source.json',receipt)
        arch = fmt.Architecture(code)
        if args.stream:
            parent = args.output/'link'
            cases = {a:load(parent/f'{a}-input.json.gz') for a in ACTORS}
            for c in cases.values():
                growth_stock(c,k)
            name,end,fn = 'size',stream.HASH,lib.apfs_resource_stream_reference
        else:
            cases = {a:inputs(args.parent,a) for a in ACTORS}
            name,end,fn = 'link',END,lib.apfs_resource_link_reference
        execute = caller.joined_reference((words,decoded),fn,formatter=arch)
        def target(c,*w):
            if args.stream:
                return size_original(parent,k,c,*w)
            return original(c,*w,code,ops)
        spills = caller.publish_spills()|set(code)|mount.ubc.STACK_PCS
        for start,span_end in vnode.NAME+vnode.mount.PREFIX+stream.LINK_SPANS+[(0x81a4a90,0x81a4aa8)]:
            if start!=0x802dc10:
                spills.update(range(B+start,B+span_end,4))
        if args.stream:
            spills.update(B+p for p in (0xa709700,0xa709708,0xa709728,0xa709730,0xa709880,
                                        0xa7098ac,0xa7098ec,0xa79be38,0xa79be3c,0xa79be40,0xa79be44))
        pair,_ = outer.stage(args.output,name,cases,(words,decoded),lib,execute,end,
                             private_end=caller.SP,stack_pcs=spills,original=target)
        assert arch.events==pair['target']['format_events']
        if args.stream:
            check_size(pair,cases)
            save(args.output/'size/handoff.json',dict(stop=hex(end),segments=pair['target']['segments'],
                 size=65539,bucket=13,stream_id='0x13579'))
            return
        check(pair,cases)
        save(args.output/'handoff.json',dict(stop=hex(END),segments=pair['target']['segments'],
             name=vnode.EXPECTED.decode(),mount_count=2,slot_order=['xfield','VFS name']))


if __name__=='__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--source-map',type=Path,default=fmt.SOURCE_MAP)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-resource-initialize')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-resource-link')
    p.add_argument('--stream',action='store_true',help='Append the data stream and set the UBC size')
    run(p.parse_args())
