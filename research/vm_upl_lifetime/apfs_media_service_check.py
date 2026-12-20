"""Resume the successful solid-state ioctl, keeping both APFS callback frames.

The volume's existing VBLK supplies the device number via vnode_specrdev.
Continue IOService::serviceMatching with the KC's own class literal, without
injecting a service object, dictionary, symbol lookup result or call return.
"""
import argparse
import copy
from pathlib import Path

import apfs_media_return_check as prior
import apfs_media_solidstate_check as solid
from apfs_media_return_check import (ACTORS, B, KC, LIVE, compressed, ctor, load,
    media, memory, parent, save, select, value)

MATCH=B+0x861f5c8
NAME=B+0x79624aa
META=B+0xaba1968
PHASE=B+0x7a92e04
SYMBOL_ZONE=B+0x7a92a78
EARLY_BOOT,LOCKDOWN=16,0xffffffff
CLASSIFY=B+0x8726990
RETURN=B+0xa6fa7c0
OUTPUT_PCS=tuple(B+x for x in (0xa6fa450,0xa6fa454,0xa6fa45c,0xa6fa460,
                              0xa6fa468,0xa6fa470,0xa6fa474))


def image(k):
    words,decoded=prior.image(k)
    decoder=parent.Cs(parent.CS_ARCH_ARM64,parent.CS_MODE_ARM)
    for start,end in ((0x81d10c8,0x81d10e4),(0xa71d880,0xa71db48),(0x8730d08,0x8730d10)):
        for pc in range(B+start,B+end,4):
            raw=k.word(pc)[0];i=next(decoder.disasm(raw,pc))
            words[pc]=raw;decoded[pc]=(i.mnemonic,i.op_str)
    return words,decoded


def drive(root,cases,words,k,end,*,stack_pcs=()):
    rows=[]
    for index in range(24):
        pair=prior.stage(root,index,cases,words,end=end,stack_pcs=OUTPUT_PCS+stack_pcs)
        t=pair['target']
        row=dict(slice=index,words=t['instructions'],stop=hex(t['stop']),strict=t['strict'])
        rows.append(row)
        for a,r in pair.items():parent.resume(cases[a],r)
        if not t['strict']:
            assert t['stop']==end
            break
        proof=media.immutable(cases,k,t['strict'])
        if proof is None:break
        row['constant']=proof['address']
    else:raise RuntimeError('service match exceeded finite scope')
    save(root/'checks.json',dict(rows=rows,new_words=sum(r['words'] for r in rows)))
    return rows


def phase_store(root,cases,words,phase):
    helpers=copy.deepcopy(cases)
    for c in helpers.values():
        ctor.add(c,PHASE,4,0xcc)
        c.update(entry=B+0x8730d08,sp=parent.SP)
        c['registers'][19:21]=[phase,PHASE&~0xfff]
    pair=prior.stage(root,0,helpers,words,end=B+0x8730d0c)
    for a,r in pair.items():
        assert r['accesses']==[['w',B+0x8730d08,PHASE,4,phase.to_bytes(4,'little').hex()]]
        cases[a]['blocks']=r['blocks']
        cases[a]['software_dispatcher_upto']=phase


def metaclass(root,cases,words):
    # The publication block needs only X0 = &OSSymbol::gMetaClass. The
    # suspended class lookup has computed that same address in its own X0.
    # Reserve just the destination word, keeping zone and class counts absent.
    helpers=copy.deepcopy(cases)
    for c in helpers.values():
        assert c['registers'][0]==META and META not in memory(c['blocks'])
        ctor.add(c,META,8,0xcc)
        c.update(entry=B+0x85c03c4,sp=parent.SP)
    pair=prior.stage(root,0,helpers,words,end=B+0x85c03e0)
    for a,r in pair.items():
        assert not r['strict'] and r['stop']==B+0x85c03e0
        assert [(op,pc,addr,n) for op,pc,addr,n,_ in r['accesses']]==[
            ('w',B+0x85c03dc,META,8)]
        assert value(memory(r['blocks']),META)==B+0x7a92bb8
        cases[a]['blocks']=r['blocks']
    return pair['target']['instructions']


def run(args):
    k=KC(args.kernel);words=image(k)
    assert parent.section(k,NAME,8)[0]==b'IOMedia\0'
    reports=[]
    for w in (0,1):
        root=args.output/f'w{w}'
        cases={a:load(args.parent/f'w{w}-empty-{a}.json.gz') for a in ACTORS}
        saved={}
        for a,c in cases.items():
            assert c['entry']==solid.END and c['registers'][0]==0
            cells=memory(c['blocks']);s=c['sp'];vnode=value(cells,c['registers'][24])
            dev=value(cells,value(cells,vnode+0x78)+0x18,4)
            assert [value(cells,s+i,4) for i in (0x24,0x28,0x2c)]==[0,w,0]
            saved[a]=(s,dev)
        prefix=drive(root/'entry',cases,words,k,MATCH)
        assert not prefix[-1]['strict'],prefix
        for a,c in cases.items():
            s,dev=saved[a];x=c['registers']
            assert x[0:2]==[NAME,0] and x[24]==dev and x[30]==B+0xa71d8c0
            assert c['sp']==s-0x60 and dev==0x1000000
        rows=drive(root/'matching',cases,words,k,RETURN)
        assert rows[-1]['strict']==[[1,B+0x85c1998,PHASE,4]],rows
        for a,c in cases.items():compressed(root/f'missing-phase-{a}.json.gz',c)
        late=copy.deepcopy(cases)
        phase_store(root/'lockdown-store',late,words,LOCKDOWN)
        classify=drive(root/'lockdown',late,words,k,CLASSIFY)
        for a,c in late.items():
            assert c['entry']==CLASSIFY and c['registers'][0]==NAME
            compressed(root/f'lockdown-{a}.json.gz',c)
        phase_store(root/'early-store',cases,words,EARLY_BOOT)
        early=drive(root/'early',cases,words,k,RETURN)
        assert early[-1]['strict']==[[1,B+0x85c19f4,META,8]],early
        count=metaclass(root/'metaclass',cases,words)
        tail=drive(root/'allocate',cases,words,k,RETURN)
        assert tail[-1]['strict']==[[1,B+0x85bfea0,SYMBOL_ZONE,8]],tail
        for a,c in cases.items():
            s,dev=saved[a];cells=memory(c['blocks'])
            assert SYMBOL_ZONE not in cells and value(cells,s+0x28,4)==w
            assert value(cells,PHASE,4)==EARLY_BOOT
            compressed(root/f'early-{a}.json.gz',c)
        reports.append(dict(writable=w,device_number=dev,entry=prefix,lookup=rows,
            early_boot=early,metaclass_words=count,allocation=tail,lockdown=classify))
    status='PASS_APFS_MEDIA_SERVICE_PREFIX'
    save(args.output/'compact.json',dict(status=status,reports=reports,
        class_name='IOMedia',phase_store=hex(B+0x8730d08),original_missing=hex(PHASE),
        dispatcher_abi=[EARLY_BOOT,LOCKDOWN],callback_returned=False,
        hardware_input=False,device_fields_published=False))
    print(status,len(reports),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-media-solidstate')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-media-service')
    run(p.parse_args())
