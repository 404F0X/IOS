"""Follow spec_strategy's device discovery and major-1 strategy dispatch."""
import argparse
from pathlib import Path

from apfs_nx_bwrite_check import (ACTORS,B,BUFFER,KC,LIVE,STRATEGY,
    add_words,compressed,dispatch,load,memory,parent,save,select,stop,value)

SOLID=B+0x81df618
MASK=B+0x81df63c
ATTACHED=B+0x81df2e8
DRIVER=B+0xa15d1e0
ROUTE=B+0xab3bb78+0x38
DISK_TABLE=B+0xadf5e10
THROTTLE=B+0xab86b80
# Meta constructors pass (this, name, super) to 857D86C at 8619258,
# 86190F8, 85FD508 and 85810E8. The inherited parent is IOResources.
ANCESTRY=((0xaba22e0,0x70a33cf,b'IOResources'),(0xaba4188,0x70a32be,b'IOService'),
          (0xaba21f0,0x70a3168,b'IORegistryEntry'),(0xaba40e8,0x709cbfc,b'OSObject'))


def image(k):
    return add_words(k,parent.image(k),dispatch.SPANS+dispatch.context.SPANS+[
         (0x81df000,0x81df988),(0x8199a48,0x8199e00),
         (0x806e618,0x806e7e8),(0x80912fc,0x809139c),(0x848e0d4,0x848e124),
         (0xa15c5b0,0xa15ca00)])


def globals_and_route(c,k):
    m=memory(c['blocks'])
    for offset,size in ((0xab8cf98,8),(0xaba4430,4),(0xab5d8c8,8),(0xab869c0,4),
                        (0xab312a0,4)):
        if B+offset not in m:parent.declare(c,k,B+offset,size)
    assert dispatch.SPEC+0x40 not in m
    parent.ctor.add(c,dispatch.SPEC+0x40,8)
    fix=parent.limits.fixups(k)
    assert fix[DISK_TABLE+0x18]['target']==value(m,ROUTE+0x18)==dispatch.DRIVER
    target=fix[DISK_TABLE+0x10]['target']
    assert target==DRIVER and ROUTE+0x10 not in m
    parent.dictionary.replace(c,ROUTE+0x10,8,target)
    c['spec_io_inputs']='compiled cold globals, adjacent major-1 strategy from the same IOMedia BSD table'


def follow(root,cases,k,words):
    for c in cases.values():
        assert c['entry']==STRATEGY
        m=memory(c['blocks']);vp=value(m,BUFFER+0x88)
        assert value(m,vp+0x78)==dispatch.SPEC and not value(m,dispatch.SPEC+0x38,1)
        globals_and_route(c,k)
    solid=stop(root,'solid',cases,words,k,SOLID)
    for c in cases.values():
        m=memory(c['blocks']);solid_status=c['registers'][0]
        is_ssd=value(m,c['sp']+12,4) if not solid_status else 0
        displacement=parent.declare(c,k,B+0xa15f2ac,4)
        assert B+0xa15d2c0+int.from_bytes(displacement,'little',signed=True)==B+0xa15e430
        assert value(m,parent.PARENT)==B+0x7a946b0
        for i,(meta,name,label) in enumerate(ANCESTRY):
            assert parent.section(k,B+name,len(label)+1)[0]==label+b'\0'
            base=B+ANCESTRY[i+1][0] if i+1<len(ANCESTRY) else 0
            assert B+meta+16 not in m
            parent.dictionary.replace(c,B+meta+16,8,base)
        c['registry_ancestry']=[label.decode() for _,_,label in ANCESTRY]
    mask=stop(root,'mask',cases,words,k,MASK)
    for c in cases.values():
        m=memory(c['blocks']);mask_status=c['registers'][0]
        bits=value(m,c['sp']) if not mask_status else 0
        unit=(bits&-bits).bit_length()-1 if bits else 0
    attached=stop(root,'attached',cases,words,k,ATTACHED)
    for c in cases.values():
        m=memory(c['blocks']);spec=dispatch.SPEC
        assert value(m,spec+0x38,2)==0x101 and value(m,spec+0x3a,2)==bool(is_ssd)
        assert value(m,spec+0x3c,4)==unit and value(m,spec+0x40)==bits
        assert 0<=unit<64
        info=THROTTLE+unit*400
        assert info not in m
        parent.declare(c,k,info,400)
        c['architecture']['cntvctss_el0']+=24
    driver=stop(root,'driver',cases,words,k,DRIVER)
    for a,c in cases.items():
        x=c['registers'];m=memory(c['blocks'])
        assert x[0]==BUFFER and x[30]==B+0x81df470 and value(m,vp+0xac,4)==1
        assert value(m,BUFFER+0x64,4)==0x1000000 and value(m,BUFFER+0x108)&16
        compressed(root/f'{a}.json.gz',c)
    return dict(solid=solid,mask=mask,attached=attached,driver=driver,
                ioctl_status=[solid_status,mask_status],solid_state=is_ssd,
                mask_bits=bits,unit=unit,attributes=hex(value(m,BUFFER+0x108)))


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words)
        print(name,r['ioctl_status'],r['solid_state'],r['mask_bits'],r['attributes'],flush=True)
    status='PASS_APFS_NX_SPEC'
    save(args.output/'compact.json',dict(status=status,reports=reports,
         stop=hex(DRIVER),hardware_input=False,device_completion=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-bwrite')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-spec')
    run(p.parse_args())
