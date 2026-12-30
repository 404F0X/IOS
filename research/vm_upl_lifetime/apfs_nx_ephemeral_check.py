"""Resolve both 21G101 checkpoint maps through their shared data-ring run."""
import argparse
import json
from pathlib import Path
import struct

from apfs_nx_ring_check import BS,FILE,OUT,ROOT,SystemImage,check_object,uint


def run(args):
    from firmware_restore import RangeFile
    ring=(args.ring/FILE).read_bytes()
    source=SystemImage(ROOT,args.image,False)
    args.output.mkdir(parents=True,exist_ok=True)
    maps=[];runs=set()
    for slot in (0,2):
        raw=ring[BS*slot:BS*(slot+1)]
        nx=ring[BS*(slot+1):BS*(slot+2)]
        check_object(raw);check_object(nx)
        assert uint(raw,24,4)==0x4000000c and uint(raw,16)==uint(nx,16)
        assert uint(raw,8)==uint(nx,0x70)+slot and uint(nx,0x88,4)==slot
        base=uint(nx,0x78);length=uint(nx,0x6c,4)
        first=uint(nx,0x90,4);active=uint(nx,0x94,4)
        entries=[]
        for j in range(uint(raw,36,4)):
            kind,sub,size,_,fs,oid,addr=struct.unpack_from('<IIIIQQQ',raw,40+j*40)
            assert kind>>30==2 and size==BS and base<=addr<base+length
            assert (addr-base-first)%length<active
            run,=[r for r in source.rows if r[2]<=addr*8 and addr*8+8<=r[2]+r[3]]
            runs.add((source.data_offset+run[4],run[5]))
            entries.append(dict(kind=kind,subtype=sub,fs=fs,oid=oid,block=addr))
        maps.append(dict(slot=slot,block=uint(raw,8),xid=uint(raw,16),
                         data_base=base,start=first,length=active,objects=entries))
    assert len(runs)==1
    at,n=runs.pop()
    assert 0<n<=64*1024
    if args.fetch:source.remote=RangeFile()
    for checkpoint in maps:
        for entry in checkpoint['objects']:
            block=source.block(entry['block'],entry['kind']&0xffff)
            assert uint(block,8)==entry['oid'] and uint(block,24,4)==entry['kind']
            assert uint(block,28,4)==entry['subtype']
            entry['xid']=uint(block,16)
            assert 0<entry['xid']<=checkpoint['xid']
            path=args.output/f"{entry['block']}.block"
            if path.exists():assert path.read_bytes()==block
            else:path.write_bytes(block)
    assert source.ranges[-1]['length']==n and source.ranges[-1]['ipsw_offset']==source.base+at
    assert len(source.cache)==1
    result=dict(status='PASS_APFS_NX_EPHEMERAL',build='21G101',
                source=source.ranges[-1],maps=maps,hardware_input=False)
    (args.output/'compact.json').write_text(json.dumps(result,indent=2)+'\n')
    print(result['status'],n,[(v['xid'],[(o['block'],o['xid']) for o in v['objects']]) for v in maps])


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--image',type=Path,default=OUT)
    p.add_argument('--ring',type=Path,default=OUT.parent/'apfs-nx-ring')
    p.add_argument('--output',type=Path,default=OUT.parent/'apfs-nx-ephemeral')
    p.add_argument('--fetch',action='store_true',help='Read just the missing compressed data run from Apple')
    run(p.parse_args())
