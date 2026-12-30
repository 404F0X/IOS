"""Resolve hw.memsize through the published OIDs, then read the VM result."""
import argparse
import copy
from pathlib import Path

from apfs_nx_memsize_check import BACK,OVERRIDE,image as base_image
from apfs_sysctl_oids_check import (ACTORS,B,KC,LIVE,LOCK,MAX_MEM,SYSCTL,
    add_words,compressed,drive,load,memory,parent,save,select,value)

READ=B+0x8476640
VM=LIVE.parent/'arm-vm-offsets-composed/missing-debug'


def image(k):
    words=parent.image(k)
    for dst,part in zip(words,base_image(k)):dst.update(part)
    return add_words(k,words,[(0x84756a8,0x8475a34),(0x847661c,0x8476724),
        (0x8476b44,0x8476f58),(0x8477664,0x8477820)])


def read_vm(source):
    c=load(source/'checkpoint.json.gz')
    total=value(memory(c['blocks']),MAX_MEM)
    assert total==load(source/'checks.json')['max_mem'] and not c['native_boot_admission']
    return total


def lookup(root,cases,k,words):
    rows=drive(root/'lookup',cases,words,k,BACK)
    assert rows[-1]['strict']==[[1,READ,MAX_MEM,8]],rows[-1]
    for a,c in cases.items():
        assert c['registers'][1]==MAX_MEM
        assert value(memory(c['blocks']),LOCK+8,4)==0x420000
        compressed(root/f'missing-max-mem-{a}.json.gz',c)
    return rows


def consume(root,cases,k,words,total,origin):
    for c in cases.values():
        parent.dictionary.replace(c,MAX_MEM,8,total)
        c['max_mem_source']=origin
    read=drive(root/'read',cases,words,k,BACK)
    assert not read[-1]['strict'],read[-1]
    for a,c in cases.items():
        m=memory(c['blocks']);s=c['sp']
        assert c['registers'][0]==0 and value(m,s+0xd0)==total and value(m,s+0xc8)==8
        assert value(m,LOCK+8,4)==0x420000
        compressed(root/f'read-{a}.json.gz',c)
    plan=drive(root/'initial',cases,words,k,OVERRIDE,stack_pcs=(B+0xa7eb6f4,B+0xa7eb7d4))
    assert not plan[-1]['strict'],plan[-1]
    for a,c in cases.items():
        x=c['registers'];sp=c['sp']
        assert x[:3]==[B+0x7991651,sp+0xc4,4]
        assert x[26]==(2500 if total==512<<20 else 36864)
        compressed(root/f'{a}.json.gz',c)
    return dict(bytes=total,origin=origin,read=read,plan=plan,objects=x[26],errno=0)


def run(args):
    root=args.output;k=KC(args.kernel);words=image(k)
    cases={a:load(args.parent/f'{a}.json.gz') for a in ACTORS}
    assert all(c['entry']==SYSCTL for c in cases.values())
    rows=lookup(root,cases,k,words)
    vm=consume(root/'vm',copy.deepcopy(cases),k,words,read_vm(args.vm),
        'arm-vm-offsets-composed/missing-debug software checkpoint, max_mem')
    model=consume(root/'8g',cases,k,words,8<<30,'8 GiB software control')
    status='PASS_APFS_SYSCTL_MEMSIZE'
    save(root/'compact.json',dict(status=status,lookup=rows,vm=vm,model=model,
        stop=hex(OVERRIDE),hardware_input=False))
    print(status,vm['objects'],model['objects'],flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--vm',type=Path,default=VM)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-sysctl-oids')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-sysctl-memsize')
    run(p.parse_args())
