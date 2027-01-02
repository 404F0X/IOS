"""Execute the APFS device diagnostics against an isolated kernel message buffer.

Supply just the named cold logging globals, the existing CPU-0 profile and
software clock readings. Keep the first absent time input independently.
"""
import argparse
from pathlib import Path

from apfs_device_caller_check import (ACTORS,B,KC,LIVE,PRINTF,compressed,drive,
    load,memory,parent,save,select,value)
from apfs_media_return_check import media

TICK=B+0x85cc6fc
MSGBUF=B+0xab35ba0
DATA=B+0xab9c23c
FIRST=B+0xa6faa40
SECOND=B+0xa6fab24


def image(k):
    words={};decoded={}
    decoder=parent.Cs(parent.CS_ARCH_ARM64,parent.CS_MODE_ARM)
    decoder.skipdata=True
    for start,end in [(0xa737e40,0xa737e6c),(0xa6faa40,0xa6fab24),
            (0x8036178,0x80375b0),(0x85cbe54,0x85cc728),
            (0x812df04,0x812e9d4),(0x8497000,0x8497a40),
            (0x802f300,0x802f690),(0x8495200,0x8495540),
            (0x7fc0000,0x7fc0d28),(0x7fc1000,0x7fc7000)]:
        a=B+start;seg=k.word(a)[1]
        assert B+end<=seg['end']
        off=seg['file']+a-seg['start']
        for i in decoder.disasm(k.raw[off:off+end-start],a):
            if len(i.bytes)==4:
                words[i.address]=bytes(i.bytes);decoded[i.address]=(i.mnemonic,i.op_str)
    return words,decoded


def cold(c,k):
    # The fixups select the compiled-in message buffer and console callbacks.
    # This is the pre-console-initialization state, not a running iPad log.
    counters=(0xab3e0d0,0xab3e130,0xab3e138)
    for p in (*counters,0xab3e1c8,0xab35bb0,0x79d8390,0x79d83a0):
        parent.iterator.fix(c,k,B+p)
    cells=memory(c['blocks'])
    assert value(cells,B+0xab3e1c8)==MSGBUF and value(cells,MSGBUF+16)==DATA
    for p,n in [(0xaba2848,4),(0xab302f0,4),(0x7a92db8,1),(0xabe907d,1),
                (0xab51e5c,16),(0xab3e1c0,8),(0xab35ba0,16),
                (0xab9c23c,0x4000),(0xab81afc,4),(0xabea038,8),(0xabea080,8),
                (0xabea078,1),(0xabf5361,1),(0xab51e58,4),(0xab3f1e8,4)]:
        assert not any(B+p+i in cells for i in range(n)),hex(p)
        parent.declare(c,k,B+p,n)
    for p in counters:
        counter=value(cells,B+p)
        assert counter not in cells and parent.declare(c,k,counter,8)==bytes(8)
    # The timestamp prefix divides cycles by ticks/second and ticks/us.
    assert B+0xab28000 not in cells
    parent.dictionary.replace(c,B+0xab28000,8,(24<<32)|24_000_000)
    # Three adjacent signed displacement tables, indexed by the formatter
    # with inclusive maxima 0xd, 0x25 and 0x78. They live inside __text.
    parent.declare(c,k,B+0x8036f18,4*(14+38+121))
    assert value(memory(c['blocks']),MSGBUF+4,4)==0x4000
    c['log_profile']='cold KC msgbuf, CPU 0, software time, unconfigured video console'


def literals(cases,k):
    # The immutable inputs observed in the two format calls. Use the same
    # section/fixup checks as the rest of the storage path, including windows
    # crossing the 32-byte boundaries inside the two long format strings.
    for addr in (0x795b298,0x7ad54c3,0x70a2185,0x704f6af,0x795b2a0,0x70aff36,
                 0x795b2c0,0x798cb09,0x79d83b0,0x795b321,0x795b340,0x795b360,
                 0x798cbab,0x799b7b0):
        assert media.immutable(cases,k,[[1,0,B+addr,4 if addr==0x79d83b0 else 1]])


def message(c):
    cells=memory(c['blocks'])
    size=value(cells,MSGBUF+8,4)
    assert 0<size<0x4000 and value(cells,MSGBUF+12,4)==0
    return bytes(cells[DATA+j] for j in range(size)).decode('ascii')


def run(args):
    k=KC(args.kernel);words=image(k);reports=[]
    for w in (0,1):
        root=args.output/f'w{w}'
        cases={a:load(args.parent/f'w{w}'/f'{a}.json.gz') for a in ACTORS}
        assert all(c['entry']==PRINTF for c in cases.values())
        prefix=drive(root/'clock',cases,words,k,FIRST)
        assert prefix[-1]['strict']==[[3,TICK,0xd53be0c4,0]],prefix[-1]
        for a,c in cases.items():
            compressed(root/f'missing-clock-{a}.json.gz',c)
            cold(c,k)
            c['architecture']['cntvctss_el0']=24000000
        literals(cases,k)
        first=drive(root/'first',cases,words,k,FIRST)
        assert not first[-1]['strict'],first[-1]
        line1='[    1.000000]: dev_init:303:  device accelerated crypto: 0 (compiled @ Jul  5 2024 18:08:38)\n'
        for a,c in cases.items():
            assert c['entry']==FIRST and message(c)==line1
            compressed(root/f'first-{a}.json.gz',c)
            c['architecture']['cntvctss_el0']+=24
        second=drive(root/'second',cases,words,k,SECOND)
        assert not second[-1]['strict'],second[-1]
        for a,c in cases.items():
            cells=memory(c['blocks'])
            d=c['registers'][19]
            block,count,features=(value(cells,d+off,n) for off,n in [(0x4f4,4),(0x510,8),(0x4f8,4)])
            assert (block,count,features)==(512,8388753,0)
            line2=(f'[    1.000001]: dev_init:306:  device_handle block size {block} '
                   f'block count {count} features {features} internal \n')
            assert message(c)==line1+line2,repr(message(c))
            assert c['registers'][20]==c['device_output']
            assert not value(cells,c['device_output'])
            compressed(root/f'{a}.json.gz',c)
        reports.append(dict(writable=w,prefix=prefix,first=first,second=second,
                            timebase_hz=24000000,lines=[line1,line2]))
    status='PASS_APFS_DEVICE_LOG'
    save(args.output/'compact.json',dict(status=status,reports=reports,stop=hex(SECOND),hardware_input=False))
    print(status,len(reports),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-device-caller')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-device-log')
    run(p.parse_args())
