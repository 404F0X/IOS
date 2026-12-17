"""One C call from the mounted ResourceFork lookup through vnode_create_internal."""
import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import apfs_resource_caller_check as caller
import apfs_query_vnode_check as vnode
import apfs_query_mount_check as mount
import apfs_resource_name as fmt
from apfs_name_select_check import B, INODE, THREAD, ctor, load, memory, save, value
from apfs_resource_caller_check import ACTORS, LIVE, VP, lookup_path, outer, select

END = B+0x81a3fa0
INNER = lookup_path.key.INNER
UNITS = ('apfs_resource_tree','apfs_query','context_free','apfs_resource_publish',
         'apfs_workspace_release','apfs_release','apfs_resource_initialize')


def inputs(args,k):
    template = fmt.cases(k)[0]
    constants = {item['address'] for item in template['constants']}
    extra = [b for b in template['blocks'] if b['address'] in constants]
    cases = {}
    for a in ACTORS:
        c = load(args.parent/'publish'/f'{a}-input.json.gz')
        assert c['entry']==caller.ENTRY
        source = args.ops/('C' if a=='C' else '')/f'apfs-registration-{a}.json.gz'
        ops = vnode.names.produced_bytes(source,vnode.names.OPS,8,B+0x81d0458,B+0x81d0458)
        lookup_path.key.supplement(c,extra+[ops])
        c.update(format_constants=template['constants'],formatter_abi='snprintf, X3..18/SIMD/NZCV unspecified')
        cases[a] = c
    return cases


def original(args,c,words,decoded):
    prefix = load(args.parent/'publish/target.json.gz')
    name = load(args.parent/'constructor/name/target.json.gz')
    formatted = load(args.parent/'constructor/format/target.json.gz')
    assert prefix['stop']==lookup_path.publish.DECISION and not prefix['strict']
    assert name['stop']==fmt.ENTRY and formatted['stop']==select.WRITEBACK
    f = formatted['frame']
    assert f['sp']==INNER and f['x'][19:30]==name['frame']['x'][19:30]
    # The staged vnode fixture cleared its preserved registers. Instead
    # execute the parameter producer and vnode entry together, starting
    # from the original snprintf return, keeping the real frame intact.
    tail = dict(c,entry=f['pc'],sp=f['sp'],registers=f['x'],blocks=list(formatted['blocks']),
                initial_q=f['q'],initial_nzcv=f['nzcv']<<28,return_sentinel=END)
    lookup_path.key.supplement(tail,c['blocks'])
    result = select.prior.raw(tail,words,decoded)
    result['segments'] = prefix['segments']+[name['instructions'],formatted['instructions'],result['instructions']]
    result['instructions'] = sum(result['segments'])
    for field in ('trace','accesses'):
        result[field] = prefix[field]+name[field]+formatted[field]+result[field]
    events = [dict(kind=fmt.architecture_kind(word),pc=pc,operand=pointer,value=v)
              for pc,word,pointer,modifier,v in formatted['architecture_events']]
    result['architecture_events'] = prefix['architecture_events']+name['architecture_events']+events+result['architecture_events']
    result['initial_frame'] = dict(x=c['registers'],sp=c['sp'],pc=c['entry'])
    return result


def check(args,cases,pair):
    old = load(args.parent/'constructor/vnode/target.json.gz')
    oracle = memory(old['blocks'])
    f = pair['target']['frame']
    assert f['sp']==INNER-0xf0 and f['x'][21]==VP and f['x'][24]==INNER+0xf0
    assert f['x'][25]==INODE and f['x'][27]==vnode.data.RECORD and f['x'][28]==ctor.NODE
    for a,row in pair.items():
        frame = row['frame']
        for i in (0,1,2,3,4,8,9,*range(19,31)):
            assert frame['x'][i]==f['x'][i],(i,hex(frame['x'][i]),hex(f['x'][i]))
        assert frame['sp']==f['sp']
        cells = memory(row['blocks'])
        scratch = cases[a]['reused_scratch']
        assert bytes(cells[scratch+j] for j in range(len(vnode.EXPECTED)+1))==vnode.EXPECTED+b'\0'
        assert value(cells,VP+0xe0)==ctor.NODE and value(cells,VP+0xd0)==value(cells,vnode.names.OPS)
        assert value(cells,VP+0x70,2)==1 and value(cells,INNER+0xa0)==0
        assert value(cells,THREAD+0x204,4)==2
        assert value(cells,INODE+0xac,4)==value(cells,ctor.NODE+0xac,4)==value(cells,THREAD+0x4a0,4)
        vnode.decode.check_record(cells,vnode.data.RECORD,slot=lookup_path.key.FP-0x68)
        for addr,n in [(VP,lookup_path.stock.SIZE),(ctor.NODE,0x1b0),(scratch,1024),
                       (INNER+0xf0,0x58),(vnode.data.ACCOUNT,8)]:
            assert value(cells,addr,n)==value(oracle,addr,n),hex(addr)
        assert value(cells,INNER-0x60,0x60)==value(memory(pair['target']['blocks']),INNER-0x60,0x60)


def mount_stock(c,a):
    origin = load(Path(c['source_link_origin'])/f'{a}-input.json.gz')
    c['ubc_inventory'] = origin['ubc_inventory']
    mount.stock_objects(c)


def mount_original(parent,c,words,decoded):
    prefix = load(parent/'target.json.gz')
    assert prefix['stop']==END and not prefix['strict']
    f = prefix['frame']
    tail = dict(c,entry=END,sp=f['sp'],registers=f['x'],blocks=prefix['blocks'],
                initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
    before = memory(tail['blocks'])
    mount_stock(tail,'target')
    initial = memory(c['blocks'])
    changed = {a for a,b in memory(tail['blocks']).items() if before.get(a)!=b}
    assert all(initial[a]==b for a,b in memory(tail['blocks']).items() if a in changed)
    assert not any(addr+i in changed for _,_,addr,n,_ in prefix['accesses'] for i in range(n))
    result = select.prior.raw(tail,words,decoded)
    result['segments'] = prefix['segments']+[result['instructions']]
    result['instructions'] += prefix['instructions']
    result['initial_frame'] = prefix['initial_frame']
    for field in ('trace','accesses','architecture_events'):
        result[field] = prefix[field]+result[field]
    return result


def check_mount(cases,pair):
    for a,row in pair.items():
        m = memory(row['blocks'])
        before = memory(cases[a]['blocks'])
        mount.check_caller(m)
        f = row['frame']
        assert f['sp']==INNER-0xf0 and f['x'][19:]==pair['target']['frame']['x'][19:]
        assert f['x'][:4]==[cases[a]['reused_scratch'],len(vnode.EXPECTED),0,0]
        assert f['x'][27:29]==[vnode.data.RECORD,ctor.NODE]
        assert value(m,mount.MP+0x40)==value(m,INNER+0xa0)==VP
        assert value(m,VP+0xd8)==mount.MP and value(m,VP+0x28)==mount.MP+0x40
        assert value(m,VP+0x20)==mount.SOURCE and value(m,mount.SOURCE+0x28)==VP+0x20
        assert value(m,mount.MP+0x10,4)==2 and value(m,VP+0xb4,4)==1
        assert value(m,mount.MP+0x20)==value(m,THREAD+0x1a8,4)==0
        old = (mount.UBC,mount.PAGER,mount.OBJECT)
        u,p,obj = (item['storage'] for item in cases[a]['ubc_inventory'])
        assert len({*old,u,p,obj})==6 and value(m,mount.SOURCE+0x78)==mount.UBC
        for item,addr in zip(cases[a]['ubc_inventory'],old):
            assert value(m,addr,item['size'])==value(before,addr,item['size'])
            assert value(m,item['stats'])==item['prior_allocated']+item['size']
            assert value(m,item['cache']+4,2)==value(m,item['items'])==0
        assert value(m,VP+0x78)==u and value(m,u+0x10)==value(m,p+0x18)==VP
        assert value(m,u)==value(m,obj+0x50)==p
        assert value(m,u+8)==value(m,p+0x10)==value(m,obj+0x68)==obj
        assert value(m,u+0x28,4)==7 and value(m,u+0x20)==value(m,obj+0x18)==0
        assert value(m,obj+0x70,4)==2
        refs = [int.from_bytes(bytes.fromhex(data),'little') for op,_,addr,n,data in row['accesses']
                if op=='w' and addr==p+4 and n==4]
        assert refs==[2,1]


def mount_joined(args,k,lib,code,arch):
    parent = args.output/'initialize'
    dest = args.output/'mount'
    dest.mkdir(exist_ok=True)
    cases = {a:load(parent/f'{a}-input.json.gz') for a in ACTORS}
    for a,c in cases.items():
        mount_stock(c,a)
    words,decoded = select.source(k,dest,mount.ubc.SPANS+mount.zone.SPANS+vnode.mount.TAIL)
    extra,ops,receipt = vnode.mount.associate.bind(k)
    words.update(extra)
    decoded.update(ops)
    save(dest/'insmntque-source.json',receipt)
    all_words = dict(words)
    for directory in (args.parent,args.output):
        all_words.update({pc:bytes.fromhex(raw) for pc,raw,*_ in json.loads((directory/'source.json').read_text())})
    execute = caller.joined_reference((all_words,decoded),lib.apfs_resource_mount_reference,formatter=arch)
    def target(c,*w):
        return mount_original(parent,c,*w)
    spills = caller.publish_spills()|set(code)|mount.ubc.STACK_PCS
    for start,end in vnode.NAME+vnode.mount.PREFIX:
        if start!=0x802dc10:  # VM-object lock helper frames use the private ABI.
            spills.update(range(B+start,B+end,4))
    pair,_ = outer.stage(args.output,'mount',cases,(words,decoded),lib,execute,mount.STRING,
                         private_end=caller.SP,stack_pcs=spills,original=target,pending=True)
    check_mount(cases,pair)


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    with TemporaryDirectory() as tmp:
        k,library,code,_,_ = fmt.build(args.kernel,args.source_map,Path(tmp))
        if args.mount:
            units = UNITS+('apfs_resource_mount','vnode_ubc_initialize','vnode_mount_associate',
                           '../vm_bootstrap/object_initialize','vfs_string_cache','vfs_name_copy')
            lib = caller.build_continuous(Path(tmp),units,libraries=(library,))
            mount_joined(args,k,lib,code,fmt.Architecture(code))
            return
        lib = caller.build_continuous(Path(tmp),UNITS,libraries=(library,))
        words,decoded = select.source(k,args.output,vnode.NAME+vnode.mount.PREFIX)
        previous = json.loads((args.parent/'source.json').read_text())
        all_words = {pc:bytes.fromhex(raw) for pc,raw,*_ in previous}
        all_words.update(words)
        all_words.update(code)
        cases = inputs(args,k)
        arch = fmt.Architecture(code)
        execute = caller.joined_reference((all_words,decoded),lib.apfs_resource_initialize_reference,formatter=arch)
        def target(c,*w):
            return original(args,c,*w)
        spills = caller.publish_spills()|set(code)|set(words)
        pair,_ = outer.stage(args.output,'initialize',cases,(words,decoded),lib,execute,END,
                             private_end=caller.SP,stack_pcs=spills,original=target)
        assert arch.events==load(args.parent/'constructor/format/target.json.gz')['architecture_events']
        check(args,cases,pair)
        save(args.output/'handoff.json',dict(segments=pair['target']['segments'],stop=hex(END),
             vnode=hex(VP),node=hex(ctor.NODE),name=vnode.EXPECTED.decode(),format_events=len(arch.events)))


if __name__=='__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--source-map',type=Path,default=fmt.SOURCE_MAP)
    p.add_argument('--ops',type=Path,default=LIVE.parent/'vfs-vnode-ops-initialize')
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-resource-record')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-resource-initialize')
    p.add_argument('--mount',action='store_true',help='Extend the saved initialize case through mount insertion')
    run(p.parse_args())
