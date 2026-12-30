"""Read the volume's own OMAP and finish the mount's mode-2 object pass.

Use --extract with LZFSE on the host, then the default run in WSL.
All source blocks are in the already cached system-image range.
"""
import argparse
import json
from pathlib import Path

from apfs_nx_ring_check import BS,OUT,ROOT,SystemImage,check_object,uint

OUTPUT=OUT.parent/'apfs-nx-volume-map'


def extract(args):
    page=(args.source/'65537.block').read_bytes()
    check_object(page)
    assert page[32:36]==b'APSB' and uint(page,8)==1026
    addr=uint(page,0x80)
    image=SystemImage(ROOT,args.image,False)
    raw=image.block(addr,11)
    assert uint(raw,8)==addr and 0<uint(raw,16)<=uint(page,16)
    assert uint(raw,24,4)==0x4000000b
    args.output.mkdir(exist_ok=True,parents=True)
    path=args.output/f'{addr}.block'
    if path.exists():assert path.read_bytes()==raw
    else:path.write_bytes(raw)
    report=dict(volume_oid=uint(page,8),volume_xid=uint(page,16),object=image.objects[-1],
                root=uint(raw,48),source=image.ranges[-1])
    (args.output/'source.json').write_text(json.dumps(report,indent=2)+'\n')
    print(addr,report['object']['xid'],report['root'])


def follow(root,cases,k,words,raw):
    from apfs_nx_omap_read_check import B,READ,compressed,load,memory,stop,value,warm
    for c in cases.values():
        x=c['registers'];m=memory(c['blocks']);nx=x[19];v=value(m,x[29]-0x88)
        assert c['entry']==B+0xa76e830 and x[0]==0 and x[20]==2
        apsb=value(m,v+0xc0);header=value(m,nx+0xc0);slots=value(m,header+0xb4,4)
        assert value(m,apsb+8)==1026 and value(m,apsb+16)==423
        block=value(m,apsb+0x80)
        assert block==uint(raw,8) and slots==14
        assert [value(m,header+0xb8+i*8) for i in range(slots)]==[1026]+[0]*(slots-1)
    request=stop(root,'request',cases,words,k,READ)
    for c in cases.values():
        x=c['registers'];m=memory(c['blocks']);buf=x[3];obj=x[19]
        assert x[:6]==[value(m,nx+0xc8),block,1,buf,0,1]
        assert value(m,obj+0x38)==buf
        warm(c,x[0],block,raw)
    loaded=stop(root,'loaded',cases,words,k,B+0xa7cc190)
    for c in cases.values():
        m=memory(c['blocks']);x=c['registers']
        assert x[0]==0 and value(m,c['sp']+0x28)==obj
        assert bytes(m[buf+i] for i in range(BS))==raw
        assert value(m,obj+0xc0)==buf and value(m,buf+16)==419
    done=stop(root,'processed',cases,words,k,B+0xa76e848)
    for c in cases.values():
        m=memory(c['blocks']);x=c['registers']
        assert x[0]==0 and x[23]==v and value(m,obj+8)==v
        assert all(value(m,p+0x10)&(1<<38) for p in (obj,v))
    returned=stop(root,'return',cases,words,k,B+0xa7ec820)
    trace=[]
    for stage in ('request','loaded','processed','return'):
        for path in sorted((root/stage).glob('slice-*/target.json.gz')):
            trace.extend(load(path)['trace'])
    assert trace.count(B+0xa76e7fc)==slots-1 and trace.count(READ)==1
    for a,c in cases.items():
        x=c['registers'];m=memory(c['blocks'])
        assert x[0]==0 and x[25]==nx and value(m,nx+0xc0)==header
        compressed(root/f'{a}.json.gz',c)
    return dict(request=request,loaded=loaded,processed=done,returned=returned,
                volume=hex(v),omap=hex(obj),block=block,xid=uint(raw,16),
                root=uint(raw,48),empty_slots=slots-1,result=x[0])


def run(args):
    import apfs_nx_omap_read_check as prior
    from apfs_nx_omap_read_check import ACTORS,B,KC,add_words,load,save,select
    k=KC(args.kernel or select.KERNEL)
    words=add_words(k,prior.image(k),[(0xa76e830,0xa76e98c),
        (0xa76e108,0xa76e12c),(0xa7cc118,0xa7cc284)])
    src=load(args.output/'source.json')
    raw=(args.output/f"{src['object']['paddr']}.block").read_bytes()
    check_object(raw)
    reports={}
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words,raw)
        print(name,r['block'],r['xid'],r['empty_slots'],r['result'],flush=True)
    status='PASS_APFS_NX_VOLUME_MAP'
    save(args.output/'compact.json',dict(status=status,reports=reports,
         stop=hex(B+0xa7ec820),source=src,hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path)
    p.add_argument('--extract',action='store_true')
    p.add_argument('--source',type=Path,default=OUT.parent/'apfs-restore-volume')
    p.add_argument('--image',type=Path,default=OUT)
    p.add_argument('--parent',type=Path,default=OUT.parent/'apfs-nx-construct-return')
    p.add_argument('--output',type=Path,default=OUTPUT)
    args=p.parse_args()
    (extract if args.extract else run)(args)
