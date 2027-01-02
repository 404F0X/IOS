"""Independent C controls for the public disk-property request and its caller."""
import argparse
import ctypes as C
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from apfs_device_property_check import BACK,CMD,END,SLOT
from apfs_media_return_check import (ACTORS,B,HERE,KC,LIVE,ctor,dispatch,
    limits,memory,parent,save,select,value)
from apfs_name_select_check import put


def dispatch_controls(root,k,words,lib):
    caller=limits.caller
    run=caller.joined_reference(words,lib.apfs_device_limits_query_reference)
    cases={a:limits.inputs(LIVE/'apfs-device-count',a,k) for a in ACTORS}
    for c in cases.values():
        c.update(entry=dispatch.ENTRY)
        c['registers'][:5]=[limits.mount.ALT,CMD,dispatch.OUTPUT,0,dispatch.context.TRO]
        c['registers'][30]=ctor.END
        ctor.add(c,dispatch.OUTPUT,8,0xcc)
        parent.declare(c,k,SLOT,4)
    pair,_=caller.outer.stage(root,'missing-plane',cases,words,lib,run,
                             B+0xa15dee8,missing=(limits.PLANE,8))
    for row in pair.values():
        assert row['frame']['x'][19:]==pair['target']['frame']['x'][19:]
        assert row['frame']['x'][19]==dispatch.OUTPUT
    enter=caller.joined_reference(words,lib.apfs_device_dispatch_reference)
    finish=caller.joined_reference(words,lib.apfs_device_dispatch_return)
    base={a:dispatch.fixture(k,CMD) for a in ACTORS}
    driver,_=caller.outer.stage(root,'dispatch',base,words,lib,enter,dispatch.DRIVER)
    resumed={}
    for a,row in driver.items():
        frame=row['frame']
        assert frame['x'][:5]==[0x1000000,CMD,dispatch.OUTPUT,0,dispatch.context.PROCESS]
        c=dict(base[a],entry=dispatch.BACK,sp=frame['sp'],registers=list(frame['x']),blocks=row['blocks'])
        c['registers'][0]=0
        if a=='target':c.update(initial_q=frame['q'],initial_nzcv=frame['nzcv']<<28)
        resumed[a]=c
    back,_=caller.outer.stage(root,'return',resumed,words,lib,finish,ctor.END)
    for row in back.values():
        assert row['frame']['sp']==ctor.SP and row['frame']['x'][0]==0
    return [r['target']['instructions'] for r in (pair,driver,back)]


def selection(words,lib,status,absent):
    d=limits.mount.SLOT
    x=[0]*31;x[19]=d;x[0]=status
    c=dict(entry=BACK,sp=ctor.SP,registers=x,blocks=[],initial_q=bytes(512).hex(),
           initial_nzcv=0x20000000,architecture={},return_sentinel=END,profile=1)
    ctor.add(c,d+0x508,4,0xcc)
    if not absent:
        ctor.add(c,ctor.SP+0x60,4)
        put(c,ctor.SP+0x60,0x12345678,4)
    actual=parent.actual(c,*words)
    model=parent.reference(SimpleNamespace(apfs_parent_reference=lib.apfs_device_property_publish),c)
    cells,n=select.compare_memory(actual,model)
    assert parent.frames(dict(target=c,C=c),actual,model)
    if absent:
        assert actual['strict']==[[1,BACK,ctor.SP+0x60,4]]
        assert value(cells,d+0x508,4)==0xcccccccc
    else:
        assert not actual['strict'] and actual['stop']==END
        assert value(cells,d+0x508,4)==(0 if status&0xffffffff else 0x12345678)
    return dict(input_status=status,missing=absent,beats=n,output=value(cells,d+0x508,4))


def run(args,lib):
    args.output.mkdir(parents=True,exist_ok=True)
    k=KC(args.kernel)
    words=select.source(k,args.output,limits.SPANS+[(0xa15ded0,0xa15deec),(0xa6fa9b4,0xa6fa9c4)])
    counts=dispatch_controls(args.output,k,words,lib)
    controls=[selection(words,lib,status,False) for status in (0,25,0x80000000,1<<32)]
    controls.append(selection(words,lib,25,True))
    status='PASS_APFS_DEVICE_PROPERTY_MODEL'
    save(args.output/'compact.json',dict(status=status,words=counts,controls=controls,
         ioctl=hex(CMD),hardware_input=False))
    print(status,counts,len(controls),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--output',type=Path,default=LIVE/'apfs-device-property-model')
    args=p.parse_args()
    with TemporaryDirectory() as tmp:
        so=Path(tmp)/'property.so'
        subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror','-O2','-fPIC',
            '-shared','-Wl,--no-undefined',*[str(HERE/(u+'.c')) for u in limits.UNITS],
            '-o',str(so)],check=True)
        run(args,C.CDLL(str(so)))
