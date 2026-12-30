"""Run the complete 21G101 checkpoint scan through two 16 KiB cache slots.

The only block source here is an explicitly warm APFS software device.
At the next read entry after each eight requests, reload the two idle
cache windows. All slot mapping, lookup, memcpy, checksum, selection and
release instructions run in the two continuing execution states.
"""
import argparse
from pathlib import Path

import apfs_device_first_block_check as first
import apfs_media_return_check as runner
import apfs_object_sum_check as checksum
from apfs_nx_ring_check import BS,FILE
from apfs_nx_scan_setup_check import (ACTORS,APFS_BYTES,B,BACK,IO_BYTES,KC,LIVE,
    MAP,READ,add_words,compressed,load,memory,parent,save,select,stop,value)

END=B+0xa7e9edc
TYPE=B+0xa7e9dac
WEIGHTS=B+0xa6e9770


def image(k):
    return add_words(k,first.image(k),checksum.SPANS+[
        (0xa7e9c98,0xa7e9f5c),(0xa770bec,0xa770c34)])


def populate(c,base,start,raw):
    m=memory(c['blocks']);x=c['registers'];dev=x[0]
    assert c['entry']==READ and x[1:3]==[base+start,1] and x[30]==B+0xa7e9d70
    assert value(m,dev+0x38)==0x33000000
    for j in range(2):
        slot=dev+j*0x28;addr=value(m,slot+0x68)
        assert addr and value(m,slot+0x78,4)==4*BS and value(m,slot+0x80)==0
        part=raw[j*4*BS:(j+1)*4*BS]
        if part:
            parent.limits.omit(c,addr,len(part))
            c['blocks'].append(dict(address=addr,data=part.hex()))
            parent.dictionary.replace(c,slot+0x70,8,base+start+4*j)
        parent.dictionary.replace(c,slot+0x7c,4,len(part))
    c['ring_input']='21G101 OS descriptor ring, two explicit 16 KiB cache windows'


def window(root,cases,k,words,base,start,raw,last):
    n=len(raw)//BS;end=END if last else READ
    for c in cases.values():
        populate(c,base,start,raw)
        if not last:c['stop_ordinal']=n+1
    pair=runner.stage(root,start//8,cases,words,end=end,
                      stack_pcs=(B+0xa770c1c,B+0xa7e9e9c,B+0xa7e9ed4))
    t=pair['target']
    assert not t['strict'] and t['stop']==end,(start,hex(t['stop']),t['strict'])
    assert t['trace'].count(READ)==t['trace'].count(TYPE)==n
    assert t['trace'].count(MAP)==n-int(last)
    checked=t['trace'].count(checksum.ENTRY)
    assert checked==sum(any(raw[j:j+BS]) for j in range(0,len(raw),BS))
    for a,row in pair.items():
        c=cases[a];buf=c['registers'][3]
        # Each completed device request is observed at the consumer's type
        # load, after the full memcpy. Inspect every write to the scratch page.
        bufdata=bytearray(BS);covered=set();index=0
        for op,pc,p,size,data in row['accesses']:
            if op=='w' and buf<=p<buf+BS:
                off=p-buf
                assert off+size<=BS
                bufdata[off:off+size]=bytes.fromhex(data)
                covered.update(range(off,off+size))
            if op=='r' and pc==TYPE:
                assert p==buf+24 and len(covered)==BS
                assert bufdata==raw[index*BS:(index+1)*BS],(a,start,index)
                index+=1;covered.clear()
        assert index==n
        c.pop('stop_ordinal',None)
        parent.resume(c,row)
        assert c['registers'][27]==423
        if not last:assert c['registers'][1]==base+start+n
    return dict(start=start,blocks=n,checksums=checked,words=t['instructions'],
                stop=hex(t['stop']),copied_bytes=len(raw))


def scan(root,cases,k,words,ring):
    for c in cases.values():
        m=memory(c['blocks']);x=c['registers'];buf=x[3]
        nx=value(m,x[22]+0xc0);base=value(m,nx+0x70);count=value(m,nx+0x68,4)
        assert x[1]==base and len(ring)==count*BS
        initial=[value(m,addr) for addr in (APFS_BYTES,IO_BYTES)]
        if WEIGHTS not in m:parent.declare(c,k,WEIGHTS,64)
    batches=[]
    for i in range(0,count,8):
        batches.append(window(root,cases,k,words,base,i,ring[i*BS:(i+8)*BS],i+8>=count))
    for a,c in cases.items():
        m=memory(c['blocks']);x=c['registers']
        assert x[21]==buf and x[23]==count and x[27]==423
        assert value(m,c['sp']+0x30,4)==1 and value(m,c['sp']+0x34,4)==3
        compressed(root/f'selected-{a}.json.gz',c)
    done=stop(root,'release',cases,words,k,BACK)
    for a,c in cases.items():
        m=memory(c['blocks']);sp=c['sp']
        assert c['registers'][0]==0 and value(m,sp+0xe4,4)==3 and value(m,sp+0xe8)==423
        assert [value(m,p) for p in (APFS_BYTES,IO_BYTES)]==[n-BS for n in initial]
        compressed(root/f'{a}.json.gz',c)
    return dict(windows=batches,base=base,count=count,checksum_calls=sum(i['checksums'] for i in batches),
                release=done,slot=3,xid=423,block=base+3,scratch_released=BS)


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    ring=(args.ring/FILE).read_bytes()
    for name in ('vm','8g'):
        root=args.output/name
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=result=scan(root,cases,k,words,ring)
        print(name,result['count'],result['block'],result['xid'],flush=True)
    status='PASS_APFS_NX_SCAN'
    save(args.output/'compact.json',dict(status=status,reports=reports,
         stop=hex(BACK),hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-scan-setup')
    p.add_argument('--ring',type=Path,default=LIVE/'apfs-nx-ring')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-scan')
    run(p.parse_args())
