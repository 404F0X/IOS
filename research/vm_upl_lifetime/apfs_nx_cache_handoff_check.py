"""Finish the per-container cache and follow the first NX object request."""
import argparse
from pathlib import Path

from apfs_nx_cache_init_check import (ACTORS,APFS_BYTES,ARRAY,B,KC,LIVE,TIME,
    add_words,array,compressed,drive,load,memory,parent,save,select,value)

SECOND_VIEW=B+0x7f71e30
AFTER_ARRAY=B+0xa7ebae4
REQUEST=B+0xa7f46c8
DESCRIPTOR=B+0x7f6aab0
CREATE=B+0xa7f4d60


def image(k):
    return add_words(k,parent.image(k),[(0x848e0d4,0x848e124),
        (0xa7eba6c,0xa7ebc1c),(0xa7f46c8,0xa7f4a38)])


def finish(root,cases,k,words):
    for c in cases.values():
        assert c['entry']==TIME and c['registers'][30]==B+0xa7eba6c
        c['architecture']['cntvctss_el0']+=24
    timing=drive(root/'time',cases,words,k,ARRAY,stack_pcs=(B+0x848e118,B+0x848e11c))
    assert not timing[-1]['strict'],timing[-1]
    for c in cases.values():
        m=memory(c['blocks']);x=c['registers'];cache=x[25]
        assert x[:2]==[SECOND_VIEW,2048] and x[30]==AFTER_ARRAY
        assert value(m,cache+0x4f0)==1
        total=value(m,cache+0x2a0,4)*value(m,cache+0x298,4)
        assert value(m,cache+0x3a8)==value(m,cache+0x3b8)==total
        assert value(m,cache+0x3b0)==4096*128
        previous=value(m,APFS_BYTES)
    allocation=array(root/'aux',cases,k,words,SECOND_VIEW,AFTER_ARRAY,B+0x1d500000)
    slot=cases['target']['registers'][0]
    handoff=drive(root/'handoff',cases,words,k,REQUEST,
        stack_pcs=tuple(B+p for p in (0xa7ebbb4,0xa7ebbbc,0xa7ebbc4,0xa7ebbcc,
                                       0xa7ebbe0,0xa7ebbe8,0xa7ebbec,0xa7ebbf0)))
    assert not handoff[-1]['strict'],handoff[-1]
    for a,c in cases.items():
        m=memory(c['blocks']);x=c['registers'];sp=c['sp'];arg=x[29]-0xd0
        assert x[:8]==[cache,0x80000000,1,DESCRIPTOR,arg,4096,0,0]
        assert x[30]==B+0xa7ebc1c
        assert value(m,APFS_BYTES)==previous+2048 and value(m,cache+0x360)==slot
        for off in range(0x2d8,0x358,16):
            assert value(m,cache+off)==0 and value(m,cache+off+8)==cache+off
        assert value(m,cache+0x188)==value(m,cache+0x190)==1024
        assert value(m,arg,4)==512 and value(m,arg+4,4)==4096
        assert value(m,arg+8)==value(m,x[19]+0x28)==1708544
        assert value(m,arg+24)==x[24] and value(m,arg+32)==1
        assert value(m,arg+40)==value(m,arg+48,16)==0
        assert value(m,sp)==value(m,sp+8,4)==1
        assert value(m,sp+16)==sp+0xf8 and value(m,sp+0xf8)==0
        compressed(root/f'request-{a}.json.gz',c)
    return dict(timing=timing,allocation=allocation,handoff=handoff,object=hex(cache),
                limit_bytes=total,aux_array=hex(slot),empty_queues=8,device=hex(x[24]))


def request(root,cases,k,words):
    # Read only the scalar prefix. Method pointers are separate fixups.
    for c in cases.values():
        raw=parent.declare(c,k,DESCRIPTOR,16)
        assert raw.hex()=='010000000000000000100000a8040000'
    rows=drive(root/'request',cases,words,k,CREATE)
    assert not rows[-1]['strict'],rows[-1]
    for a,c in cases.items():
        m=memory(c['blocks']);x=c['registers']
        assert x[:6]==[x[19],0x4a8,1,4096,0x80000000,0] and x[30]==B+0xa7f4a38
        assert value(m,x[19]+0x180)==0 and x[22]==DESCRIPTOR
        assert value(m,c['sp']+0x40)==1 and value(m,c['sp']+0x48)==0
        compressed(root/f'{a}.json.gz',c)
    return dict(rows=rows,type=x[2],bytes=x[1],block_size=x[3],flags=hex(x[4]),
                stop=hex(CREATE),lock=hex(value(m,x[19]+8)))


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        root=args.output/name
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        state=finish(root,cases,k,words)
        obj=request(root,cases,k,words)
        reports[name]=dict(state=state,request=obj)
        print(name,state['limit_bytes'],obj['stop'],flush=True)
    status='PASS_APFS_NX_CACHE_HANDOFF'
    save(args.output/'compact.json',dict(status=status,reports=reports,hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-cache-init')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-cache-handoff')
    run(p.parse_args())
