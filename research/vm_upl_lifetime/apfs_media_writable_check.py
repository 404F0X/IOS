"""Bind the IOMedia field stores to the suspended DKIOCISWRITABLE call.

The initializer runs on explicit software arguments, on a separate stack.
Only its actual object stores cross to the saved driver frame of the same
implementation. The unmodified frame remains an independent missing-input case.
"""
import argparse
import copy
import ctypes as C
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace

import apfs_device_geometry_check as geometry
import apfs_media_return_check as prior
from apfs_media_return_check import (ACTORS, B, GETTER, HERE, KC, LIVE, MEDIA,
    compressed, ctor, limits, memory, parent, save, select, value)
from apfs_name_select_check import put

INIT, STORED, ALLOC, SUPER, NEXT = (B+i for i in
    (0xa159ad0, 0xa159bfc, 0xa159b74, 0xa159bac, 0xa6fa344))
FIELD = MEDIA+0x9d
FIELDS = ((0x98,4), (0x9c,1), (0x9d,1), (0xc8,8), (0xa0,8), (0xa8,8))
SPANS = [(0xa159ad0,0xa159bfc), (0xa15997c,0xa159984),
         (0xa15db24,0xa15db28), (0xa15e15c,0xa15e168), (0xa15d318,0xa15d354),
         (0x81dfd50,0x81dfda4), (0x81d31e8,0x81d31fc),
         (0xa6fa28c,0xa6fa290), (0xa6fa330,0xa6fa348)]


def image(k):
    decoder=parent.Cs(parent.CS_ARCH_ARM64,parent.CS_MODE_ARM)
    words={};decoded={}
    for lo,hi in SPANS:
        for pc in range(B+lo,B+hi,4):
            raw=k.word(pc)[0];i=next(decoder.disasm(raw,pc))
            words[pc]=raw;decoded[pc]=(i.mnemonic,i.op_str)
    return words,decoded


def init(frame,name,writable):
    size,block=frame['media_bytes'],frame['logical_block_size']
    assert block==512 and value(memory(frame['blocks']),MEDIA+0xa8)==size
    x=[0x31310000+i*0x100 for i in range(31)]
    x[:8]=[MEDIA,0,size,block,1,1,writable,0];x[30]=ctor.END
    end={'new':ALLOC,'super':SUPER}.get(name,STORED)
    c=dict(name=name,entry=INIT,return_sentinel=end,registers=x,sp=parent.SP,
           initial_q=bytes(512).hex(),initial_nzcv=0x20000000,profile=1,
           blocks=[],architecture={})
    ctor.add(c,parent.SP-0x70,0x70,0xcd)
    ctor.add(c,MEDIA+0x90,0x40,0xcc)
    # Opaque, non-null software object identities. Neither is dereferenced.
    put(c,MEDIA+0x90,0 if name=='new' else B+0x18d70000)
    put(c,MEDIA+0xb8,0 if name=='super' else B+0x18d71000)
    put(c,MEDIA+0xa0,block if name=='base' else 0)
    put(c,MEDIA+0xa8,size+block if name=='size' else size)
    put(c,MEDIA+0xc8,4096 if name=='block' else block)
    if name in ('unchanged','writable'):
        put(c,FIELD,writable ^ (name=='writable'),1)
    if name=='missing-old':limits.omit(c,FIELD,1)
    return c


def compare(cases,words,fn):
    t=parent.actual(cases['target'],*words)
    g=parent.reference(SimpleNamespace(apfs_parent_reference=fn),cases['C'])
    # The saved parent frames differ in one old APFS stack slot. Every
    # access still compares, and every inherited difference must be untouched.
    old=set()
    if cases['target']['entry']==GETTER:
        start=cases['target']['sp']+0x1c0+0x10
        left,right=(memory(cases[a]['blocks']) for a in ACTORS)
        old={a for a in range(start,start+8) if left[a]!=right[a]}
        for result in (t,g):
            assert all(old.isdisjoint(range(a,a+n)) for _,_,a,n,_ in result['accesses'])
    _,beats=select.compare_memory(t,g,dead_bytes=old)
    assert parent.frames(cases,t,g),(t['frame']['pc'],g['frame']['pc'])
    return {'target':t,'C':g},dict(words=t['instructions'],stop=hex(t['stop']),
        ordered_beats=beats,strict=t['strict'])


def fields(row):
    writes=[]
    for op,pc,address,n,data in row['accesses']:
        if op!='w' or not MEDIA<=address<MEDIA+0xd0:continue
        for i in range(0,n,8):
            raw=bytes.fromhex(data)[i:i+8]
            writes.append((pc,address+i,raw))
    return writes


def publish(c,row):
    # Copy exactly the field writes. Do not carry the initializer's stack,
    # open-client handle, expansion handle or untouched backing bytes over.
    assert FIELD not in memory(c['blocks'])
    for _,a,raw in fields(row):
        limits.omit(c,a,len(raw))
        c['blocks'].append(dict(address=a,data=raw.hex()))
    c['writability_source']='software IOMedia::init X6 via A159BF0'


def run(args,lib):
    args.output.mkdir(parents=True,exist_ok=True)
    words=image(KC(args.kernel))
    frames={a:prior.checkpoint(args.parent,a) for a in ACTORS}
    for c in frames.values():
        assert c['entry']==GETTER and c['registers'][0]==MEDIA
        assert c['registers'][19]==c['sp']+0x1c0+0x28
        c['return_sentinel']=NEXT
    _,missing=compare(frames,words,lib.apfs_media_writable_reference)
    assert missing['strict']==[[1,GETTER,FIELD,1]]
    controls=[];queries=[]
    for name,w in [('new',0),('super',0),('missing-old',0),('unchanged',1),
                   ('writable',1),('base',0),('size',1),('block',0),('block',1)]:
        cases={a:init(frames[a],name,w) for a in ACTORS}
        pair,record=compare(cases,words,lib.apfs_media_init_reference)
        controls.append(dict(name=name,x6=w,**record))
        for a,row in pair.items():
            writes=fields(row)
            if name=='missing-old':
                assert row['strict']==[[1,B+0xa159b48,FIELD,1]] and not writes
                continue
            assert not row['strict'] and row['stop']==cases[a]['return_sentinel']
            if name in ('new','super'):
                assert not writes
                continue
            assert row['frame']['x'][22]==int(name!='unchanged')
            assert [(addr-MEDIA,len(raw)) for _,addr,raw in writes]==list(FIELDS)
            assert [int.from_bytes(raw,'little') for _,_,raw in writes]==[
                3,1,w,frames[a]['logical_block_size'],0,frames[a]['media_bytes']]
            assert writes[2]==(B+0xa159bf0,FIELD,bytes([w]))
            old=[pc for op,pc,addr,*_ in row['accesses'] if op=='r' and addr==FIELD]
            assert old==([B+0xa159b48] if name in ('unchanged','writable') else [])
        if name!='block':continue
        consumers=copy.deepcopy(frames)
        for a,c in consumers.items():publish(c,pair[a])
        results,query=compare(consumers,words,lib.apfs_media_writable_reference)
        for a,row in results.items():
            s=frames[a]['sp']+0x1c0;regs=row['frame']['x']
            assert not row['strict'] and row['stop']==NEXT and row['frame']['sp']==s
            assert ['r',GETTER,FIELD,1,bytes([w]).hex()] in row['accesses']
            assert ['w',B+0xa15e160,s+0x28,4,w.to_bytes(4,'little').hex()] in row['accesses']
            cells=memory(row['blocks']);assert value(cells,s+0x28,4)==w
            assert regs[:5]==[value(cells,regs[24]),0x4004644f,s+0x24,0,regs[23]]
            assert regs[30]==B+0xa6fa28c
            c=consumers[a];parent.resume(c,row)
            compressed(args.output/f'w{w}-{a}.json.gz',c)
        queries.append(dict(x6=w,result_u32=w,errno=0,**query))
    status='PASS_APFS_MEDIA_WRITABLE'
    save(args.output/'compact.json',dict(status=status,unmodified=missing,init=controls,
         queries=queries,next_command='DKIOCISSOLIDSTATE',next_command_pc=hex(NEXT),
         initializer_boundary=hex(STORED),hardware_input=False,complete_initializer=False,
         source='same-side field stores from explicit software reinitialization',
         earlier_query_words_reexecuted=0))
    print(status,len(controls),queries,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-media-return')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-media-writable')
    args=p.parse_args()
    with TemporaryDirectory() as tmp:
        so=Path(tmp)/'media-writable.so'
        subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror','-O2','-fPIC',
            '-shared','-Wl,--no-undefined',
            *[str(HERE/(u+'.c')) for u in geometry.UNITS+('apfs_media_init',)],
            '-o',str(so)],check=True)
        run(args,C.CDLL(str(so)))
