"""Extract the complete flat NX descriptor ring from the cached OS UDIF run."""
import argparse
import json
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'recovery'))
from apfs_system_volume import SystemImage,ROOT,OUT,check_object,uint

FILE='21G101-descriptors.bin'
BS=4096


def run(image,output):
    import lzfse
    nx=(image/'21G101-NXSB.bin').read_bytes()
    check_object(nx)
    base=uint(nx,0x70);count=uint(nx,0x68,4)
    assert nx[32:36]==b'NXSB' and uint(nx,36,4)==BS
    assert 0<count<1<<31 and base+count<=uint(nx,40)
    os=SystemImage(ROOT,image,False)
    start=base*8;end=(base+count)*8
    # This image stores all descriptor slots, including unused ones, in one run.
    row,=[r for r in os.rows if r[2]<=start and end<=r[2]+r[3]]
    method,_,first,sectors,at,size=row
    assert method==0x80000007 and sectors<=8192
    raw=lzfse.decompress(os.read(os.data_offset+at,size))
    assert len(raw)==sectors*512
    ring=raw[(start-first)*512:(end-first)*512]
    assert len(ring)==count*BS
    objects=[]
    for slot in range(count):
        block=ring[slot*BS:(slot+1)*BS]
        if not any(block):continue
        check_object(block)
        objects.append(dict(slot=slot,paddr=base+slot,kind=hex(uint(block,24,4)),
                            xid=uint(block,16),subtype=uint(block,28,4)))
    for row in json.loads((image/'volume.json').read_text())['objects']:
        if not base<=row['paddr']<base+count:continue
        offset=(row['paddr']-base)*BS
        assert ring[offset:offset+BS]==(image.parent/'apfs-restore-volume'/f"{row['paddr']}.block").read_bytes()
    output.mkdir(parents=True,exist_ok=True)
    path=output/FILE
    if path.exists():assert path.read_bytes()==ring
    else:path.write_bytes(ring)
    result=dict(status='PASS_APFS_NX_RING',member=os.name,build='21G101',
        start=base,count=count,block_size=BS,objects=objects,empty=count-len(objects),
        source=os.ranges[-1],first_sector=first,partition_sector=os.start,hardware_input=False)
    (output/'compact.json').write_text(json.dumps(result,indent=2)+'\n')
    print(result['status'],base,count,result['empty'],objects,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--image',type=Path,default=OUT)
    p.add_argument('--output',type=Path,default=OUT.parent/'apfs-nx-ring')
    args=p.parse_args()
    run(args.image,args.output)
