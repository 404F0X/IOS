"""Load the five ephemeral objects in the selected 21G101 checkpoint.

The same software device serves the existing descriptor window, then two
preloaded data windows. The APFS map cursor determines the physical reads.
"""
import argparse
from pathlib import Path

import apfs_nx_range_insert_check as tree
import apfs_nx_object_check as obj
import apfs_object_sum_check as checksum
from apfs_nx_map_check import (ACTORS,B,BS,KC,LIVE,NEXT,READ,add_words,
    compressed,load,memory,parent,save,select,stop,value)

SELECT=B+0xa7f0750
RETURN=B+0xa7ea740
CONSUMED=B+0xa7ea8a0
BACK=B+0xa7ec7a4
COPIED=B+0xa7ec800
SWITCH=B+0xa7f08c8
TYPES={
    17:(0x7f6ab10,0x7f6f670,0xe0,parent.NX_REAPER_ID,0x1d740000),
    18:(0x7f6ab40,0x7f6f6b0,0xc8,parent.NX_REAP_LIST_ID,0x1d780000),
    5:(0x7f6ac80,0x7f6f5b0,0x430,parent.NX_SPACEMAN_ID,0x1d7c0000),
    2:(0x7f6aae0,0,0x110,None,None)}


def image(k):
    return add_words(k,tree.image(k),checksum.SPANS+[(0xa7ea4b0,0xa7eac0c),
        (0xa770bec,0xa770c84),(0xa6fa140,0xa6fa150),
        (0xa6fdda0,0xa6fddec),(0xa79ca18,0xa79ca98),
        (0xa6f9674,0xa6f9a6c),(0xa6f9b48,0xa6f9ba0),
        (0xa76d5e4,0xa76dbe8),(0xa7ffc58,0xa80022c),
        (0xa7ec7a4,0xa7ec7a8),(0xa7ec7f0,0xa7ec800)])


def start(root,cases,k,words,entries,blocks):
    for c in cases.values():
        assert c['entry']==NEXT
        x=c['registers'];m=memory(c['blocks'])
        nx=x[0];dev=value(m,nx+0xc8);cache=value(m,nx+0xd0)
    rows=stop(root,'descriptor',cases,words,k,SELECT)
    for c in cases.values():
        x=c['registers'];m=memory(c['blocks'])
        assert x[0]==entries[0]['kind'] and x[30]==B+0xa7ea688
        assert value(m,x[29]-0xb8)==entries[0]['block']
        assert value(m,dev+0x38)==0x33000000
        for index in (0,4):
            part=entries[index:index+4];start=part[0]['block']
            slot=dev+0x28*(index//4);buf=value(m,slot+0x68)
            assert all(e['block']==start+j for j,e in enumerate(part))
            raw=b''.join(blocks[e['block']] for e in part)
            assert len(raw)<=value(m,slot+0x78,4)==4*BS
            parent.limits.omit(c,buf,len(raw))
            c['blocks'].append(dict(address=buf,data=raw.hex()))
            parent.dictionary.replace(c,slot+0x70,8,start)
            parent.dictionary.replace(c,slot+0x7c,4,len(raw))
        c['checkpoint_input']='cached 21G101 ephemeral objects, slots 4..8'
    return dict(rows=rows,device=hex(dev),cache=hex(cache),container=hex(nx))


def prepare(c,k,kind):
    template,view,size,_,_=TYPES[kind]
    if kind==2:return  # The transient range tree supplied this descriptor.
    parent.declare(c,k,SWITCH+4*(kind-1),4)
    parent.declare(c,k,obj.TYPE_JUMP+4*(kind-1),4)
    for off in range(0,48,8):
        addr=B+template+off
        if addr in parent.limits.fixups(k):parent.iterator.fix(c,k,addr)
        else:parent.declare(c,k,addr,8)
    raw=parent.declare(c,k,B+view+0x28,8)
    assert int.from_bytes(raw[4:],'little')&0xfffff8==size


def spaceman(root,cases,k,words,ptr,buf):
    index=parent.DATA_BASE+7
    zone=B+0xab60f40+index*0xc0
    need=stop(root,'published',cases,words,k,SELECT,[1,B+0x8088ee4,zone+0x40,8])
    sizes=parent.ordinary_sizes()
    for c in cases.values():
        m=memory(c['blocks']);count=value(m,buf+0x38)
        assert count==53 and sizes[6]<count*4<=sizes[7]
        assert c['registers'][0]==zone and not value(m,ptr+0x3d0)
    # Only the data heap slot is provided. The initializer writes the
    # vector pointer, count-dependent entries and the two device states.
    inv=parent.Inventory(k);inv.next_index=index;inv.next_address=B+0x1d800000
    inv.zone(cases,None,sizes[7])
    done=stop(root,'initialized',cases,words,k,SELECT)
    for c in cases.values():
        m=memory(c['blocks']);array=value(m,ptr+0x3d0)
        assert array==inv.zones[sizes[7]]['pointers'][-1] and not value(m,ptr+0x3d8)
        expected=(value(m,buf+0x24,4)&0xffffff)|(3<<24)
        assert all(value(m,array+4*i,4)==expected for i in range(count))
    return need+done,dict(count=count,bytes=count*4,entry=hex(expected),vector=hex(array))


def consume(root,cases,k,words,e,data,last):
    kind=e['kind']&0xffff;template,view,size,index,address=TYPES[kind]
    for c in cases.values():
        x=c['registers'];m=memory(c['blocks'])
        assert c['entry']==SELECT and x[0]==e['kind']
        assert value(m,x[29]-0xb8)==e['block']
        if kind!=2:prepare(c,k,kind)
        elif SWITCH+4 not in m:parent.declare(c,k,SWITCH+4,4)
    request=stop(root,'request',cases,words,k,obj.CREATE)
    for c in cases.values():
        x=c['registers'];cache=x[0]
        assert x[1:4]==[size,kind,BS] and x[30]==RETURN
    missing=[]
    if view:
        missing=stop(root,'zone',cases,words,k,RETURN,[1,B+0x802711c,B+view,8])
        obj.provision(cases,k,index,address,size,B+view)
    allocated=stop(root,'allocated',cases,words,k,RETURN)
    for c in cases.values():
        m=memory(c['blocks']);ptr=c['registers'][0];buf=value(m,ptr+0x38)
        assert ptr and value(m,ptr)==cache and buf
        bucket=value(m,cache+0x2b8)+(e['oid']&value(m,cache+0x2b4,4))*8
        previous=value(m,bucket)
    read=stop(root,'read',cases,words,k,READ)
    for c in cases.values():
        m=memory(c['blocks']);x=c['registers']
        assert x[1:6]==[e['block'],1,buf,0,1]
        assert [value(m,ptr+i) for i in (0x70,0x78,0x80)]==[e['oid'],e['xid'],e['block']]
    consumed=stop(root,'verified',cases,words,k,CONSUMED)
    for c in cases.values():
        m=memory(c['blocks'])
        assert c['registers'][0]==0 and bytes(m[buf+j] for j in range(BS))==data
    vector=None
    if kind==5:
        assert not last
        publish,vector=spaceman(root,cases,k,words,ptr,buf)
    else:
        publish=stop(root,'published',cases,words,k,BACK if last else SELECT)
    for c in cases.values():
        m=memory(c['blocks'])
        assert value(m,bucket)==ptr and value(m,ptr+0x50)==bucket
        assert value(m,ptr+0x48)==previous
        if previous:assert value(m,previous+0x50)==ptr+0x48
    return dict(request=request,zone=missing,allocated=allocated,read=read,verified=consumed,
                publish=publish,object=hex(ptr),buffer=hex(buf),oid=e['oid'],block=e['block'],
                type=kind,prior_head=hex(previous),spaceman=vector)


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    active=load(args.blocks/'compact.json')['maps'][-1]
    assert active['xid']==423 and active['block']==14678
    entries=active['objects']
    blocks={e['block']:(args.blocks/f"{e['block']}.block").read_bytes() for e in entries}
    header=(args.source/'14679.block').read_bytes()
    for name in ('vm','8g'):
        root=args.output/name
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        begin=start(root,cases,k,words,entries,blocks)
        items=[]
        for j,e in enumerate(entries):
            row=consume(root/f'object-{j}',cases,k,words,e,blocks[e['block']],j==len(entries)-1)
            items.append(row)
            print(name,j,e['block'],row['object'],flush=True)
        for c in cases.values():assert c['registers'][0]==0
        copy=stop(root,'adopt',cases,words,k,COPIED)
        for a,c in cases.items():
            x=c['registers'];m=memory(c['blocks']);dst=value(m,x[25]+0xc0)
            assert bytes(m[dst+i] for i in range(BS))==header
            compressed(root/f'{a}.json.gz',c)
        reports[name]=dict(begin=begin,objects=items,adopt=copy,active_block=14679,bytes_compared=BS)
    status='PASS_APFS_NX_LOAD'
    save(args.output/'compact.json',dict(status=status,reports=reports,
         stop=hex(COPIED),hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-map')
    p.add_argument('--blocks',type=Path,default=LIVE/'apfs-nx-ephemeral')
    p.add_argument('--source',type=Path,default=LIVE/'apfs-restore-volume')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-load')
    run(p.parse_args())
