"""Enter apfs_mount using the returned container and a cached volume.

The APFS VFS caller's mode-2 switch and the segment after the container
lookup are separate components. The lookup, its path and slot selection are
external conditions. Execute the actual BL, the first mount and a separate
immediate repeat on the retained volume without changing its fields.
"""
import argparse
import copy
from pathlib import Path

import apfs_nx_mount_return_check as prior
from apfs_nx_mount_return_check import (ACTORS,B,KC,LIVE,add_words,cached,
    compressed,ctor,load,memory,parent,read,save,select,stop,value)

ARGS=B+0x1e150000
MP=B+0x1e100000
ALLOC_VIEW=B+0x7f70620
FREE_VIEW=B+0x7f70670
APFS_BYTES=B+0xae14de0
ALLOCATED=B+0xa780018
SWITCH=B+0xa780380
MODE=B+0xa7807b8
TABLE=B+0xa7821e4
SELECT=B+0xa780864
CALL=B+0xa780b98
ENTRY=B+0xa7c7e84
HELD=B+0xa7c7ef4
LOCK=B+0xab81ee8
CALENDAR=B+0xaba5a60
FREQUENCY=B+0xaba5a58
CLOCKED=B+0xa7c8024
NOTICE=B+0xa6f8178
PUBLISH=B+0xa7c8400
RETURN=B+0xa780bb0
DEV=B+0x81d10c8
MOUNTING=B+0xa79d05c


def image(k):
    return add_words(k,prior.image(k),[(0xa77ff48,0xa77ffb0),(0xa77ffec,0xa780018),
        (0x81cfdc8,0x81cfdd4),(0x85ed560,0x85ed578),(0xa780380,0xa7803b4),
        (0xa780780,0xa7807b8),(0xa780864,0xa780898),(0xa780b48,0xa780bd0),
        (0xa775404,0xa7754b0),(0xa7811f4,0xa781290),(0xa7813c8,0xa7814a0),
        (0x81d10c8,0x81d10e4),(0x848ef48,0x848ef90),(0x7ff70ec,0x7ff71f4),
        (0x7ff6e84,0x7ff6fd0),(0x802f5d0,0x802f628),(0x815ab30,0x815ab98),
        (0xa6f8178,0xa6f8280),(0xa7cc41c,0xa7cc608),(0xa7c7e84,0xa7c84d8),
        (0xa7e9b18,0xa7e9ba4)])


def calendar(c):
    # XNU clock.c: clock_initialize_calendar, zero offset and no NTP adjustment.
    # The APFS logging profile already supplied the software tick frequency.
    m=memory(c['blocks']);hz=value(m,B+0xab28000,4)
    assert hz==24000000
    scale=((1<<63)//hz)*2
    for addr,n,data in [(LOCK,8,0),(FREQUENCY,8,hz),(CALENDAR,8,10**9),
            (CALENDAR+8,8,0),(CALENDAR+16,8,scale),(CALENDAR+24,8,0),
            (CALENDAR+48,16,0)]:
        assert not any(addr+j in m for j in range(n))
        parent.dictionary.replace(c,addr,n,data)
    thread=c['architecture']['tpidr_el1']
    ticks=c['architecture']['cntvctss_el0']+value(m,value(m,thread+0x1a0)+0x50)
    sec,remaining=divmod(ticks,hz)
    assert sec==1 and remaining
    nsec=((remaining*scale>>32)*10**9)>>32
    c['calendar_input']=dict(hz=hz,ticks=ticks,base_sec=0,base_frac=0,
        adjustment=0,offset_ticks=0,uncontended=True,device_time=False)
    return sec*10**9+nsec


def variable_view(c,k,view):
    # Two distinct variable-size call sites describe the same 324-byte type.
    m=memory(c['blocks'])
    for off,n in [(0,8),(8,8),(0x20,2),(0x48,4)]:
        assert not any(view+off+j in m for j in range(n))
        parent.declare(c,k,view+off,n)
    cur=memory(c['blocks'])
    assert value(cur,view+4,4)==0x144 and value(cur,view+0x48,4)==0x6c
    assert not value(cur,view+8) and not value(cur,view+0x20,2)


def caller(root,cases,k,words,nx,vp,oid):
    sp=cases['target']['sp']
    before=value(memory(cases['target']['blocks']),APFS_BYTES)
    for c in cases.values():
        m=memory(c['blocks']);x=c['registers']
        assert c['entry']==ctor.END and x[0]==0 and value(m,c['sp']+16)==nx
        assert ARGS+8 not in m and TABLE+8 not in m
        # A separate VFS frame in declared stack space. Only address arithmetic
        # uses the opaque mount argument before the omitted caller segments.
        c.update(entry=B+0xa77ff48,sp=sp+0x870)
        x[:4]=[MP,vp,0,0];x[30]=ctor.END
        c['volume_input']=dict(mode=2,device_vnode=hex(vp),slot=0,container=hex(nx),
            origin='independent VFS frame; opaque mount, argument contents, device lookup and slot choice external')
    index=stop(root,'index',cases,words,k,B+0xa77ffb0)
    for c in cases.values():
        assert c['sp']==sp and c['registers'][24]==MP+0x84
        assert not value(memory(c['blocks']),sp+0x8c,4)
        c['entry']=B+0xa77ffec
    descriptor=stop(root,'args-view',cases,words,k,ALLOCATED,[1,B+0x8026c88,ALLOC_VIEW+0x48,4])
    for c in cases.values():variable_view(c,k,ALLOC_VIEW)
    sizes=parent.ordinary_sizes()
    index_zone=parent.DATA_BASE+next(i for i,n in enumerate(sizes) if n>=0x144)
    assert index_zone==648 and sizes[index_zone-parent.DATA_BASE]==384
    zone=B+0xab60f40+index_zone*0xc0
    request=stop(root,'args-zone',cases,words,k,ALLOCATED,[1,B+0x8088ee4,zone+0x40,8])
    inv=parent.Inventory(k);inv.next_index=index_zone;inv.next_address=ARGS-7*0x4000
    inv.zone(cases,None,384)
    allocated=stop(root,'allocated',cases,words,k,ALLOCATED)
    for c in cases.values():
        x=c['registers'];m=memory(c['blocks'])
        assert x[19]==ARGS and x[21]==ARGS+0x114 and x[28]==APFS_BYTES
        assert value(m,APFS_BYTES)==before+0x144 and not any(read(m,ARGS,384))
        # The payload is supplied at the mode dispatch, after allocation.
        # No user copy or default-option path is claimed.
        parent.dictionary.replace(c,ARGS+8,2,2)
        displacement=parent.declare(c,k,TABLE+8,4)
        assert B+0xa7803a8+int.from_bytes(displacement,'little',signed=True)==B+0xa780780
        c['entry']=SWITCH
    choice=stop(root,'mode',cases,words,k,MODE)
    for c in cases.values():
        assert c['registers'][26]==1 and c['registers'][28]==APFS_BYTES
        assert value(memory(c['blocks']),sp+0x98,4)==0x1000000
        c['entry']=SELECT;c['registers'][0]=nx
    entry=stop(root,'entry',cases,words,k,ENTRY)
    for c in cases.values():
        m=memory(c['blocks']);x=c['registers'];sp=c['sp']
        assert x[:4]==[nx,oid,0,sp+0xc8] and x[30]==RETURN and x[24:27]==[oid,nx,1]
        assert value(m,sp+0x58)==vp and value(m,sp+0xd0)==nx
        assert value(m,nx+0x24c,4)==1 and not value(m,nx+0x1d0)
    return dict(index=index,args_view=descriptor,args_zone=request,allocated=allocated,
        mode=choice,entry=entry)


def follow(root,cases,k,words,raw):
    first=cases['target'];m=memory(first['blocks']);sp=first['sp'];out=sp+0xc8
    nx=value(m,sp+16);device=value(m,nx+0xc8);vp=value(m,device)
    oid=value(m,value(m,nx+0xc0)+0xb8);spec=value(m,vp+0x78)
    assert oid==1026 and value(m,nx+0x24c,4)==0 and not value(m,nx+0x13c,1)
    thread=first['architecture']['tpidr_el1'];depth=value(m,thread+0x1a8,4)
    stages=caller(root,cases,k,words,nx,vp,oid)
    stages['held']=stop(root,'held',cases,words,k,HELD)
    for c in cases.values():
        cur=memory(c['blocks']);vol=value(cur,c['sp']+0x28)
        assert c['registers'][0]==0 and not value(cur,out)
        body=cached(cur,vol,oid,65537,raw);ref=value(cur,vol+0x18)
        assert value(cur,ref)==value(m,ref)+(1<<40)
        assert not value(cur,vol+0x148) and not value(cur,vol+0x21c0)
    stages['clock']=stop(root,'clock',cases,words,k,CLOCKED,[1,B+0x7ff7130,LOCK,4])
    for c in cases.values():
        cur=memory(c['blocks'])
        assert value(cur,thread+0x1a8,4)==depth+1 and not value(cur,vol+0x148)
        stamp=calendar(c)
    stages['clocked']=stop(root,'clocked',cases,words,k,CLOCKED)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert c['registers'][0]==stamp and value(cur,LOCK)==0x1010000
        assert value(cur,thread+0x1a8,4)==depth and not value(cur,vol+0x148)
        assert value(cur,vol+0x1f60)==value(cur,thread+0x4a0,4)
    stages['notice']=stop(root,'notice',cases,words,k,NOTICE)
    for c in cases.values():
        cur=memory(c['blocks']);x=c['registers']
        assert x[0]==vol and x[2]==(1<<63)-1 and value(cur,x[1],16)==1<<64
        assert value(cur,vol+0x120)==0x20 and value(cur,vol+0x148)==stamp
        assert value(cur,vol+0x1f60)==0 and not value(cur,vol+0x2260,1)
    stages['publish']=stop(root,'publish',cases,words,k,PUBLISH)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert c['registers'][19]==vol and c['registers'][21]==out and not value(cur,out)
        assert value(cur,vol+0x140)==value(cur,body+0x100)
        assert value(cur,vol+0x150)==value(cur,body+0xb0)
        assert value(cur,vol+0xd8)==body+0x2c0 and value(cur,vol+0x18c,4)&1
    stages['success']=stop(root,'success',cases,words,k,RETURN)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert c['registers'][0]==0 and c['sp']==sp and value(cur,out)==vol
        assert read(cur,body,4096)==raw and value(cur,ref)==value(m,ref)+(1<<40)
    repeat=copy.deepcopy(cases)
    for c in repeat.values():c['entry']=CALL
    stages['retry']=stop(root,'retry',repeat,words,k,ENTRY)
    for c in repeat.values():
        assert c['registers'][:4]==[nx,oid,0,out] and value(memory(c['blocks']),out)==vol
    stages['busy']=stop(root,'busy',repeat,words,k,RETURN)
    for a,c in repeat.items():
        cur=memory(c['blocks']);success=memory(cases[a]['blocks'])
        assert c['registers'][0]==16 and c['sp']==sp and not value(cur,out)
        assert value(cur,ref)==value(success,ref) and value(cur,vol+0x148)==stamp
        assert value(cur,LOCK)==value(success,LOCK) and value(cur,vol+0x1f60)==0
        assert read(cur,body,4096)==raw and value(cur,vol+0x120)==0x20
    stages['dev']=stop(root,'dev',cases,words,k,DEV)
    for c in cases.values():
        assert c['registers'][0]==vp and c['registers'][30]==B+0xa781284
        assert value(memory(c['blocks']),vol+0x3a8,4)==0
    stages['mounting']=stop(root,'mounting',cases,words,k,MOUNTING)
    for a,c in cases.items():
        cur=memory(c['blocks']);x=c['registers']
        assert x[0]==vol and x[30]==B+0xa781490 and parent.section(k,x[1],9)[0]==b'mounting\0'
        assert value(cur,vol+0x3a8,4)==value(cur,spec+0x18,4)==0x1000000
        assert value(cur,out)==vol and value(cur,vol+0x1f60)==0
        compressed(root/f'{a}.json.gz',c)
    return dict(stages=stages,container=hex(nx),volume=hex(vol),oid=oid,block=65537,
        output=hex(out),device=hex(value(m,spec+0x18,4)),mode=2,slot=0,
        clock_profile=first['calendar_input'],stamp_ns=stamp,first_errno=0,repeat_errno=16,
        successful_reference_delta=1,extra_reference_after_repeat=0,vfs_returned=False)


def run(args):
    k=KC(args.kernel);words=image(k);reports={};raw=args.block.read_bytes()
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words,raw)
        print(name,r['volume'],r['stamp_ns'],r['first_errno'],r['repeat_errno'],r['device'],flush=True)
    status='PASS_APFS_NX_VOLUME_ENTER'
    save(args.output/'compact.json',dict(status=status,reports=reports,hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-mount-return')
    p.add_argument('--block',type=Path,default=LIVE/'apfs-restore-volume/65537.block')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-volume-enter')
    run(p.parse_args())
