"""Single input for the two shared data-zone allocations and live VFS return."""
import argparse
from pathlib import Path
from tempfile import TemporaryDirectory

import apfs_query_cache_check as cache
import apfs_query_stream_check as stream
import apfs_query_register_check as register
import apfs_query_unwind_check as unwind
import apfs_resource_initialize_check as init
import apfs_volume_handoff as volume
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


def original(c,words,decoded,code,ops,*,complete=False):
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
    if complete:
        leg(register.CLEANUP,plain)
        leg(unwind.release.END,clear)
        leg(caller.END,plain)
    else:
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


def complete_inputs(parent,k,a,*,image=False):
    c = load(parent/f'{a}-input.json.gz')
    m = memory(c['blocks'])
    assert c['shared_source'] and value(m,register.prepare.VOLUME+0xc0)==0
    register.inventory(c)
    c['blocks'].extend(register.source.trace_inputs(k))
    unwind.stock_record_return(c,k,value(m,B+0x79d3b18))
    if image:
        volume.attach(c,a)
        return c
    ctor.add(c,caller.INFO+0x108,8)
    put(c,register.prepare.VOLUME+0xc0,caller.INFO)
    put(c,caller.INFO+0x108,8)
    c.update(explicit_volume_field=dict(address=caller.INFO+0x108,bits=8))
    return c


def check_complete(pair,cases):
    node,record = ctor.NODE,vnode.data.RECORD
    for a,row in pair.items():
        c = cases[a]
        before,m = memory(c['blocks']),memory(row['blocks'])
        f = row['frame']
        assert f['sp']==c['sp']==caller.CALLER and f['x'][0]==0
        assert f['x'][19:30]==c['registers'][19:30] and f['x'][30]==caller.END
        slot = value(m,register.GLOBAL+0xd48)+13*8
        assert value(before,slot)==INODE and value(m,slot)==node
        assert value(m,node+0x18)==slot and value(m,node+0x10)==INODE
        register.check_source_chain(m,node+0x10)
        assert value(m,node+0x30)==register.gate_address(c) and value(m,register.gate_address(c))==0
        assert value(m,register.STATS)==64 and value(m,register.LOCAL+4,2)==value(m,register.SLOTS)==0
        flags = [int.from_bytes(bytes.fromhex(d),'little') for op,pc,p,n,d in row['accesses']
                 if op=='w' and p==node+0x2c and pc in (B+0xa79bf50,B+0xa79c138)]
        assert flags==[10,8] and value(m,node+0x2c,4)==8
        assert value(m,THREAD+0x204,4)==value(m,THREAD+0x1a8,4)==0
        assert value(m,INODE+0x144,4)==value(before,INODE+0x144,4)+1
        assert value(m,INODE+0x20)==SOURCE and value(m,SOURCE+0xe0)==INODE
        assert value(m,caller.SLOT)==VP and value(m,VP+0xe0)==node and value(m,node+0x20)==VP
        assert value(m,node+0xe0)==value(m,node+0xf8)==value(m,value(m,VP+0x78)+0x20)==65539
        assert value(m,unwind.FREE_RECORD)==record
        assert value(m,unwind.decode.STATS)==value(m,unwind.decode.STATS+8)==96
        assert value(m,unwind.decode.CACHE+6,2)==1
        scratch = c['reused_scratch']
        unwind.release.check_stocked_zone(m,unwind.SCRATCH_INDEX,scratch,1024,returned=True,
                                          allocations=2,swapped=True)
        assert not any(m[p+i] for p,n in [(scratch,1024),(record,96)] for i in range(n))
        assert value(m,vnode.data.ACCOUNT)==c['mount_charge']+536
        assert value(m,unwind.release.IO_BYTES)==80
    assert pair['C']['result']['returned'] and pair['C']['result']['value']==0


def repeat(root,words,lib,execute,*,image=False):
    for inherited in ((False,) if image else (False,True)):
        name = 'repeat-inherited' if inherited else 'repeat'
        cases = {a:caller.resume(root/'return',a,caller.END,caller.CALLER) for a in ACTORS}
        for c in cases.values():
            c.update(entry=caller.ENTRY)
            assert c['registers'][19]==INODE
            if inherited:
                put(c,register.prepare.VOLUME+0xc0,0)
                c.pop('explicit_volume_field')
        end = B+0xa7cc3dc if inherited else caller.END
        pair,m = outer.stage(root,name,cases,words,lib,execute,end,private_end=caller.SP,
                             missing=(0x108,8) if inherited else None)
        assert outer.EMPTY not in pair['target']['trace'] and caller.hit.HIT in pair['target']['trace']
        if image:
            volume.check_reads(pair,cases)
        assert bool(pair['C']['result']['returned'])==bool(not inherited)
        before = memory(cases['target']['blocks'])
        assert value(before,VP+0x64,4)==1 and value(m,VP+0x64,4)==2
        assert value(before,VP+0x78)==value(m,VP+0x78) and value(m,caller.SLOT)==VP
        assert value(before,VP+0x74,4)==value(m,VP+0x74,4)==1041
        assert value(m,MP+0x10,4)==2 and value(m,THREAD+0x204,4)==0
        assert value(m,vnode.data.ACCOUNT)==value(before,vnode.data.ACCOUNT)
        assert value(m,unwind.release.IO_BYTES)==value(before,unwind.release.IO_BYTES)
        assert value(m,register.STATS)==value(before,register.STATS)
        if not inherited:
            for a,row in pair.items():
                f = row['frame']
                assert f['x'][0]==0 and f['sp']==caller.CALLER
                assert f['x'][19:]==cases[a]['registers'][19:]
        save(root/name/'handoff.json',dict(stop=hex(end),iocount=[1,2],vid=1041,
             volume_pointer='constructor' if image else 'null' if inherited else 'supplied',returned=not inherited))


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    with TemporaryDirectory() as tmp:
        k,library,code,ops,_ = fmt.build(args.kernel,args.source_map,Path(tmp))
        units = init.UNITS+('apfs_resource_mount','vnode_ubc_initialize','vnode_mount_associate',
                            '../vm_bootstrap/object_initialize','vfs_string_cache','vfs_name_copy')
        if args.stream or args.complete:
            units += ('apfs_named_stream','apfs_resource_stream')
        if args.complete:
            units += ('apfs_resource_complete',)
        lib = caller.build_continuous(Path(tmp),units,libraries=(library,))
        spans = caller.SPANS+lookup_path.key.SPANS+[(0x85ed4f4,0x85ed510),(0x8088eb0,0x8089050)]
        spans += lookup_path.query.SPANS+lookup_path.leaf.SPANS+[(0xa7a0388,0xa7a03e0)]
        spans += lookup_path.returns.SPANS+lookup_path.drop.SPANS+lookup_path.decode.SPANS
        spans += lookup_path.publish.SPANS+vnode.NAME+vnode.mount.PREFIX
        spans += mount.ubc.SPANS+mount.zone.SPANS+vnode.mount.TAIL
        spans += cache.SPANS+stream.complete.SPANS+stream.LINK_SPANS
        if args.stream or args.complete:
            spans += stream.data.DATA+stream.growth.SPANS
        if args.complete:
            spans += register.SPANS+unwind.SPANS
        words,decoded = select.source(k,args.output,spans)
        extra,extra_ops,receipt = vnode.mount.associate.bind(k)
        words.update(extra)
        decoded.update(extra_ops)
        save(args.output/'insmntque-source.json',receipt)
        arch = fmt.Architecture(code)
        if args.repeat:
            execute = caller.joined_reference((words,decoded),lib.apfs_resource_complete_reference)
            return repeat(args.output,(words,decoded),lib,execute,image=args.image)
        if args.complete:
            cases = {a:complete_inputs(args.parent,k,a,image=args.image) for a in ACTORS}
            name,end,fn = 'return',caller.END,lib.apfs_resource_complete_reference
        elif args.stream:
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
            return original(c,*w,code,ops,complete=args.complete)
        spills = caller.publish_spills()|set(code)|mount.ubc.STACK_PCS
        for start,span_end in vnode.NAME+vnode.mount.PREFIX+stream.LINK_SPANS+[(0x81a4a90,0x81a4aa8)]:
            if start!=0x802dc10:
                spills.update(range(B+start,B+span_end,4))
        if args.stream or args.complete:
            spills.update(B+p for p in (0xa709700,0xa709708,0xa709728,0xa709730,0xa709880,
                                        0xa7098ac,0xa7098ec,0xa79be38,0xa79be3c,0xa79be40,0xa79be44))
        if args.complete:
            for start,n in [(0xa79bfdc,4),(0xa79c0dc,3),(0xa79c158,3),(0xa709848,6)]:
                spills.update(B+start+4*i for i in range(n))
            spills.update(B+p for p in (0xa7099a4,0xa7099c4,0xa7099cc,0xa7094dc,0xa7094f0,
                                        0xa709508,0xa709578,0xa709810))
        pair,_ = outer.stage(args.output,name,cases,(words,decoded),lib,execute,end,
                             private_end=caller.SP,stack_pcs=spills,original=target)
        assert arch.events==pair['target']['format_events']
        if args.complete:
            check_complete(pair,cases)
            if args.image:
                volume.check_reads(pair,cases)
            flags = cases['target']['volume_header']['flags'] if args.image else 8
            save(args.output/'return/handoff.json',dict(stop=hex(end),segments=pair['target']['segments'],
                 size=65539,bucket=13,flags=[10,8],locks=0,errno=0,volume_bits=flags,
                 scratch_bytes=1024,record_bytes=95,record_slot=96,io_bytes=80))
            if args.image:
                execute = caller.joined_reference((words,decoded),fn)
                repeat(args.output,(words,decoded),lib,execute,image=True)
            return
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
    p.add_argument('--parent',type=Path)
    p.add_argument('--output',type=Path)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument('--image',action='store_true',help='Use the 21G101 constructor output and follow the cached hit')
    mode.add_argument('--stream',action='store_true',help='Append the data stream and set the UBC size')
    mode.add_argument('--complete',action='store_true',help='Register, clean up and return to the caller')
    mode.add_argument('--repeat',action='store_true',help='Re-enter with the saved result of --complete')
    args = p.parse_args()
    args.complete = args.complete or args.repeat or args.image
    args.parent = args.parent or LIVE/('apfs-resource-link/size' if args.complete else 'apfs-resource-initialize')
    args.output = args.output or LIVE/('apfs-resource-image' if args.image else
                                       'apfs-resource-complete' if args.complete else 'apfs-resource-link')
    run(args)
