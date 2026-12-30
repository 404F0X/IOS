"""Follow vnode_close, spec_close and the registered IOMedia d_close call.

Preserve the first missing lock, then run the IOMedia lock initializer
and stop where the device's BSD client would be needed. A separate caller
test supplies d_close's result at the ABI and runs the remaining VFS
cleanup. Never overwrite the original driver checkpoint with this result.
"""
import argparse
import copy
from pathlib import Path

import apfs_nx_volume_recirculate_check as prior
from apfs_device_dispatch_check import spec_vector
from apfs_nx_spec_check import DISK_TABLE,ROUTE
from apfs_nx_volume_enter_check import ctor
from apfs_nx_volume_register_check import COUNT,stock
from apfs_nx_volume_vfs_return_check import CLEANED
from apfs_nx_volume_recirculate_check import (ACTORS,APFS_BYTES,B,CLOSE,KC,LIVE,
    LOCK,add_words,compressed,free_view,load,memory,parent,read,save,select,slots,stop,value)

VNOP_CLOSE=B+0xab37bf0
INACTIVE=B+0xab37c30
SPEC_CLOSE=B+0x81e0744
DEV_LOCK=B+0xabf7578
DEV_HEAD=B+0xab3dcb8
DEV_VIEW=B+0x7ae46e0
DRIVER=B+0xa15aa54
DRIVER_RETURN=B+0x81e096c
DRIVER_LOCK=B+0xadf6078


def image(k):
    return add_words(k,prior.image(k),[(0x81a9740,0x81a9838),(0x81c9b54,0x81c9cf4),
        (0x819fe98,0x81a03e8),(0x81e0744,0x81e0b38),(0x81e0ce8,0x81e0cec),
        (0x81e0ddc,0x81e0dfc),(0x81a6a64,0x81a6ef8),(0x818523c,0x8185804),
        (0xa15aa54,0xa15ad74),(0xa15ff80,0xa15ff94),(0xa159920,0xa159990),
        (0x81d4224,0x81d42c0),(0x81c5f3c,0x81c5f48),
        (0x807f058,0x807f16c),(0x819f2d8,0x819f814)])


def opened(root,cases,helpers,k,words,vp,spec):
    # Use the retained vnode_get return before vnode_ref_ext. The same
    # successful open assumed at the pathname join selects the VBLK tail.
    # Only the previously unmodelled si_opencount field crosses this join.
    for c in helpers.values():
        m=memory(c['blocks']);dev=value(m,spec+0x18,4)
        assert value(m,vp+0x78)==spec and value(m,vp+0x70,2)==3
        assert not value(m,spec+0x1c,4) and value(m,vp+0x64,4)==1
        c['entry']=B+0x81e0ce8
        x=c['registers'];x[0]=0;x[21]=dev;x[24]=vp+0x78;x[26]=dev>>24
        c['open_driver_input']='successful external d_open result from the vnode_open assumption'
    rows=stop(root,'open-count',helpers,words,k,B+0x81e0dfc)
    for a,c in cases.items():
        m=memory(c['blocks']);part=memory(helpers[a]['blocks'])
        assert read(m,spec+0x18,4)==read(part,spec+0x18,4)
        assert not value(m,spec+0x1c,4) and value(part,spec+0x1c,4)==1
        parent.dictionary.replace(c,spec+0x1c,4,value(part,spec+0x1c,4))
        c['spec_open_join']='VBLK si_opencount from separate successful d_open tail'
    return rows


def dev_locks(cases,k):
    # devsw_locks uses TAILQ_HEAD_INITIALIZER. The two free sites share
    # a type, but the uncontended unlock uses the second one (+0x80).
    row=stock(cases,k,DEV_VIEW,665,0x1e380000,40,48,False)
    fix=parent.limits.fixups(k)
    for off in (16,32):
        assert fix[DEV_VIEW+off]['target']==fix[DEV_VIEW+0x80+off]['target']
    for c in cases.values():
        m=memory(c['blocks'])
        assert DEV_LOCK not in m and DEV_HEAD not in m and DEV_HEAD+8 not in m
        assert parent.declare(c,k,DEV_VIEW+0x80+40,8)==read(m,DEV_VIEW+40,8)
        for off,key in ((0,'zone'),(8,'stats')):
            parent.dictionary.replace(c,DEV_VIEW+0x80+off,8,row[key])
        assert parent.declare(c,k,DEV_LOCK,8)==bytes(8)
        assert parent.declare(c,k,DEV_HEAD,8)==bytes(8)
        assert fix[DEV_HEAD+8]['target']==DEV_HEAD
        parent.iterator.fix(c,k,DEV_HEAD+8)
        c['devsw_input']='uncontended lock, compiled empty TAILQ and two 48-byte slots'
    return list(reversed(row['pointers'][-2:]))


def driver_locks(root,cases,k,words):
    # The registry at +8 is already the geometry/strategy registry. Start
    # after selecting the same major, and execute both original allocations.
    from apfs_nx_resolve_check import replenish
    from apfs_nx_volume_vfs_return_check import HELP
    helpers=copy.deepcopy(cases)
    base=DRIVER_LOCK-0x18
    for c in helpers.values():
        before=memory(c['blocks']);zone=value(before,B+0x7ad6fa0)
        cc=value(before,zone+64);pool=value(before,cc+8)
        assert zone==B+0xab60f40+671*0xc0 and value(before,cc+4,2)==1
        assert not any(base+0x10+i in before for i in range(24))
        assert not any(HELP+i in before for i in range(0x4000))
        ptrs=[B+0x1e400000,value(before,pool)]
        replenish(c,671,16,ptrs[0],1)
        parent.ctor.add(c,HELP,0x4000);parent.ctor.add(c,base+0x10,24)
        c.update(entry=B+0xa15ff80,sp=HELP+0x3f00)
        c['registers'][19:21]=[base,1]
    rows=stop(root,'driver-locks',helpers,words,k,B+0xa15ff94)
    for a,c in cases.items():
        c['blocks']=helpers[a]['blocks'];parent.limits.omit(c,HELP,0x4000)
        cur=memory(c['blocks'])
        assert value(cur,base+0x10,4)==1 and not value(cur,cc+4,2)
        assert [value(cur,DRIVER_LOCK+i) for i in (0,8)]==ptrs
        for p in ptrs:assert value(cur,p,4)==0x22000000 and not value(cur,p+8)
        c['driver_lock_input']='independent IOMedia initialization tail at major 1 and one extra IOLock slot'
    return rows


def invoke(root,cases,helpers,k,words):
    m=memory(cases['target']['blocks']);node=value(m,LOCK+16)
    vp=value(m,node+16);spec=value(m,vp+0x78);dev=value(m,spec+0x18,4)
    assert cases['target']['entry']==CLOSE and not value(m,spec+16)&1
    assert dev==0x1000000 and value(m,COUNT,4)==2
    stages={'open-count':opened(root,cases,helpers,k,words,vp,spec)}
    stages['ordinal']=stop(root,'ordinal',cases,words,k,SPEC_CLOSE,[1,B+0x81c9c60,VNOP_CLOSE,4])
    for a,c in cases.items():
        cur=memory(c['blocks']);offsets,vec=spec_vector(k,a)
        assert [value(cur,vp+i,4) for i in (0x60,0x64,0xb0)]==[0,1,0]
        assert offsets[VNOP_CLOSE]==9 and offsets[INACTIVE]==41
        assert read(cur,value(cur,vp+0xd0),len(vec))==vec
        assert value(cur,value(cur,vp+0xd0)+9*8)==SPEC_CLOSE
        for d in (VNOP_CLOSE,INACTIVE):
            assert d not in cur
            parent.dictionary.replace(c,d,4,offsets[d])
    stages['spec']=stop(root,'spec',cases,words,k,SPEC_CLOSE)
    for c in cases.values():
        cur=memory(c['blocks']);args=c['registers'][0]
        assert value(cur,args)==VNOP_CLOSE and value(cur,args+8)==vp and value(cur,args+16,4)==3
    stages['stock']=stop(root,'stock',cases,words,k,B+0x81e086c,[1,B+0x802760c,DEV_VIEW,8])
    locks=dev_locks(cases,k)
    stages['locked']=stop(root,'locked',cases,words,k,B+0x81e086c)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert value(cur,DEV_HEAD)==locks[0] and value(cur,DEV_HEAD+8)==locks[0]
        assert value(cur,locks[0]+0x18,4)==dev and value(cur,locks[0]+0x1c,4)==0x6000
    stages['unlocked']=stop(root,'unlocked',cases,words,k,B+0x81e08b8)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert not value(cur,DEV_HEAD) and value(cur,DEV_HEAD+8)==DEV_HEAD
        assert slots(cur,665)==locks[:1] and value(cur,spec+0x1c,4)==1
    stages['flushed']=stop(root,'flushed',cases,words,k,B+0x81e08f8)
    for c in cases.values():assert not c['registers'][0]
    stages['route']=stop(root,'route',cases,words,k,DRIVER,[1,B+0x81e0950,ROUTE+8,8])
    fix=parent.limits.fixups(k)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert not value(cur,spec+0x1c,4) and value(cur,DEV_HEAD)==locks[1]
        assert ROUTE+8 not in cur and fix[ROUTE+8]['target']!=DRIVER
        for off in (16,24):
            assert fix[DISK_TABLE+off]['target']==value(cur,ROUTE+off)
        assert fix[DISK_TABLE+8]['target']==DRIVER
        parent.dictionary.replace(c,ROUTE+8,8,fix[DISK_TABLE+8]['target'])
        c['close_route']='major 1 IOMedia BSD table with the already installed strategy and ioctl'
    stages['driver']=stop(root,'driver',cases,words,k,DRIVER)
    for c in cases.values():
        x=c['registers']
        assert x[:3]==[dev,3,0x6000] and x[30]==DRIVER_RETURN
    pending=copy.deepcopy(cases)
    stages['missing-lock']=stop(root,'missing-lock',pending,words,k,DRIVER_RETURN,
        [1,B+0xa15aa7c,DRIVER_LOCK,8])
    for c in pending.values():assert DRIVER_LOCK not in memory(c['blocks'])
    stages['driver-locks']=driver_locks(root,pending,k,words)
    stages['client']=stop(root,'client',pending,words,k,B+0xa15ac44)
    for a,c in pending.items():
        cur=memory(c['blocks']);minor=value(cur,value(cur,value(cur,B+0xadf6068)))
        assert minor==c['registers'][22] and value(cur,minor,1)&5==1
        assert value(cur,minor+0x20)==512 and not value(cur,minor+8)
        assert value(cur,minor+16) and not value(cur,minor+0x30) and not value(cur,minor+0x40)
        assert all(value(cur,value(cur,DRIVER_LOCK+i)+8) for i in (0,8))
        compressed(root/f'{a}.json.gz',c)
    return stages,vp,spec,node,locks


def caller(root,cases,k,words,vp,spec,node,locks,rc,stages):
    prefix='ok-' if not rc else 'error-'
    for c in cases.values():
        assert c['entry']==DRIVER and c['registers'][30]==DRIVER_RETURN
        c['entry']=DRIVER_RETURN;c['registers'][0]=rc
        c['driver_return_input']=dict(result=rc,external=True,source='conditional caller control')
    def step(name,pc,missing=None):
        label=prefix+name
        stages[label]=stop(root,label,cases,words,k,pc,missing)
    step('closed',B+0xa71be5c)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert c['registers'][0]==rc and not value(cur,DEV_HEAD)
        assert slots(cur,665)==locks and value(cur,DEV_HEAD+8)==DEV_HEAD
        assert not value(cur,spec+0x1c,4) and not value(cur,spec+16)&1
        assert all(not value(cur,vp+i,4) for i in (0x60,0x64,0xb0))
    step('unlinked',CLEANED,[1,B+0x85eced4,B+0x7f6c2b0,8])
    for c in cases.values():
        cur=memory(c['blocks'])
        assert not value(cur,LOCK+16) and value(cur,COUNT,4)==1
        assert c['registers'][:2]==[B+0x7f6c2b0,node] and value(cur,node+24,4)==0x6000000
        assert value(cur,APFS_BYTES)==432
        free_view(c,k,cur,B+0x7f6c230,B+0x7f6c2b0,96)
    step('released',CLEANED)
    saved={}
    for a,c in cases.items():
        cur=memory(c['blocks']);s=c['sp']
        assert slots(cur,669)==[node] and not any(read(cur,node,96))
        assert not value(cur,value(cur,LOCK)+8) and value(cur,APFS_BYTES)==336
        assert c['registers'][27]==1
        saved[a]=[value(cur,s+0x810+i) for i in
            (0x48,0x40,0x38,0x30,0x28,0x20,0x18,0x10,8,0,0x50,0x58)]
        assert saved[a][-1]==ctor.END
    step('return',ctor.END)
    for a,c in cases.items():
        assert c['registers'][0]==1 and c['registers'][19:31]==saved[a] and c['sp']==s+0x870
    return dict(external_d_close=rc,vnode_close=rc,vfs_errno=1,device_list_empty=True,
        released_entry_bytes=96,observed_apfs_counter=336,component_return=hex(ctor.END))


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        root=args.output/name
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        helpers={a:load(args.lookup/name/f'get-{a}.json.gz') for a in ACTORS}
        stages,vp,spec,node,locks=invoke(root,cases,helpers,k,words)
        controls=[caller(root,copy.deepcopy(cases),k,words,vp,spec,node,locks,rc,stages)
                  for rc in (0,6)]
        reports[name]=dict(stages=stages,driver=hex(DRIVER),first_missing_lock=hex(DRIVER_LOCK),
            stop=hex(B+0xa15ac44),minor_client=0,driver_completed=False,conditional_returns=controls,mount_installed=False)
        print(name,controls,flush=True)
    status='PASS_APFS_NX_VOLUME_CLOSE'
    save(args.output/'compact.json',dict(status=status,reports=reports,hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-volume-recirculate')
    p.add_argument('--lookup',type=Path,default=LIVE/'apfs-nx-volume-lookup')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-volume-close')
    run(p.parse_args())
