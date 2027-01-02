"""Hypothesis: the inherited empty IOStorageFeatures dictionary passes the
native OSDictionary cast, supplies no named feature, and reaches either the
saved IOCTL caller or the first unproduced runtime input. Resume both saved
parent outputs at A15DB7C; do not execute the completed parent chain. Only
actual format8 fixups and immutable KC literal bytes may be admitted. In
particular, boot-created Boolean singleton state is not defaulted from BSS.
"""
import argparse
import copy
import ctypes as C
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace

import apfs_parent_check as parent
import apfs_media_features_translate as trans
from apfs_parent_check import ACTORS,B,KC,LIVE,HERE,ctor,load,memory,save,value,limits,declare,section,compressed,select

ENTRY,END=B+0xa15db7c,B+0x81dfd50


def inputs(root,actor):
    folder=root/'table-512'/'cleanup'/'slice-07'
    c=load(folder/f'{actor}-input.json.gz');row=load(folder/f'{actor}.json.gz')
    assert row['stop']==ENTRY and row['status']==0 and not row['strict']
    parent.resume(c,row)
    inherited=load(root/'objects.json')['value']
    assert c['registers'][0]==inherited
    cells=memory(c['blocks'])
    assert value(cells,inherited)==B+0x7a912d0 and value(cells,inherited+0x14,4)==0
    c.update(parent_checkpoint=str(folder/f'{actor}.json.gz'),
             inherited_value=inherited,completed_parent_words_reexecuted=0)
    return c


def reference(lib,c):
    return parent.reference(SimpleNamespace(apfs_parent_reference=lib.apfs_media_features_reference),c)


def checkpoint(root,actor='C'):
    """Resume the same-side final consumer frame, retaining the strict read."""
    root=Path(root);assert actor in ACTORS
    index=load(root/'checks.json')['rows'][-1]['slice'];folder=root/f'slice-{index:02d}'
    c=load(folder/f'{actor}-input.json.gz');row=load(folder/f'{actor}.json.gz')
    parent.resume(c,row)
    return c


def stage(root,index,cases,words):
    folder=root/f'slice-{index:02d}';folder.mkdir(parents=True,exist_ok=True)
    for c in cases.values():c.update(name=f'media-features-{index:02d}',return_sentinel=END)
    same=(folder/'target.json.gz').exists() and all(load(folder/f'{a}-input.json.gz')==c for a,c in cases.items())
    if same and (folder/'checks.json').exists():return {a:load(folder/f'{a}.json.gz') for a in ACTORS}
    for a,c in cases.items():compressed(folder/f'{a}-input.json.gz',c)
    if same:target=load(folder/'target.json.gz')
    else:target=parent.actual(cases['target'],*words);compressed(folder/'target.json.gz',target)
    translation=folder/'apfs_media_features_translation.inc'
    translation.write_text(trans.source(*words,target['trace']))
    save(folder/'source.json',[[pc,words[0][pc].hex(),*words[1][pc]] for pc in sorted(set(target['trace']))])
    with TemporaryDirectory() as tmp:
        so=Path(tmp)/'media-features.so'
        subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror','-Wno-unused-function','-O2','-fPIC','-shared',
                        '-DAPFS_MEDIA_FEATURES_TRANSLATION="'+str(translation.resolve())+'"',
                        str(HERE/'apfs_media_features.c'),'-o',str(so)],check=True)
        result=reference(C.CDLL(str(so)),cases['C']);compressed(folder/'C.json.gz',result)
    _,beats=select.compare_memory(target,result,(ctor.STACK,parent.SP+0x100),stack_pcs=tuple(B+x for x in
        (0xa15db8c,0xa15dbf8,0xa15dc00,0xa15dc50,0xa15dc58,0xa15dca8,0xa15dcb0,0xa15dd04,0xa15e0c8)))
    assert parent.frames(cases,target,result)
    save(folder/'checks.json',dict(status='PASS',words=target['instructions'],stop=hex(target['stop']),
                                  strict=target['strict'],visible_accesses=beats,active_registers_and_SP=True))
    print(index,target['instructions'],hex(target['stop']-B),target['strict'],flush=True)
    return {'target':target,'C':result}


# startup_phase, class zones and the data heap header have runtime producers.
# Their on-disk bytes cannot supply initialized state.
# zc_magazine_zone is published by zone_init, even though its KC slot is in __DATA_CONST.
# The major-1 d_close slot is also republished when IOMedia registers.
# Its file fixup points at the generic pre-registration placeholder.
RUNTIME_FIELDS=((B+0xab3bbb8,8),(B+0x79d3b78,4),(B+0x79d3b90,8),(B+0x7a65668,8),(B+0x7a92e04,4),(B+0x7a92a78,8),(B+0x7ad5e74,4),
                (B+0x7a921b0,8),(B+0x7a91428,8),(B+0x7ad5588,8),(B+0x7ad5568,8))


def immutable(cases,k,strict):
    kind,pc,address,n=strict[0]
    if kind!=1:return None
    if any(address<start+size and address+n>start for start,size in RUNTIME_FIELDS):
        return None
    proof=limits.fixups(k).get(address)
    if proof is not None:
        for c in cases.values():parent.iterator.fix(c,k,address)
        return dict(kind='actual-format8-fixup',address=hex(address),proof=proof)
    try:raw,proof=section(k,address,n)
    except KeyError:return None
    if proof['section'] not in ('__cstring','__const'):return None
    # Read-only __const is allowed only when the containing segment is const
    # or executable text. A writable runtime slot has its own producer.
    if proof['section']=='__const' and proof['segment'] not in ('__TEXT','__TEXT_EXEC','__DATA_CONST'):return None
    if proof['section']=='__cstring':
        # Native strlen reads SIMD windows around the immutable key literal.
        first=address&~31;last=(address+n+31)&~31
        raw,proof=section(k,first,last-first);address,n=first,last-first
    for c in cases.values():limits.omit(c,address,n);declare(c,k,address,n)
    return dict(kind='immutable-KC-bytes',address=hex(address),bytes=raw.hex(),proof=proof)


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    save(args.output/'experiment.json',dict(hypothesis=__doc__,
         inputs='each actor own apfs-parent/table-512/cleanup/slice-07 output',
         sources=['local KC actual words and format8 fixups','XNU10063.141.1/libkern/c++/OSBoolean.cpp:52-84',
                  'XNU10063.141.1/libkern/c++/OSDictionary.cpp:getObject(const char *)'],
         boundary='stop at first runtime input; no hardware state or method result supplied'))
    k=KC(args.kernel);words=parent.image(k);cases={a:inputs(args.parent,a) for a in ACTORS}
    start=copy.deepcopy(cases);rows=[]
    for i in range(24):
        pair=stage(args.output,i,cases,words);target=pair['target']
        row=dict(slice=i,words=target['instructions'],stop=hex(target['stop']),strict=target['strict']);rows.append(row)
        if not target['strict']:
            assert target['stop']==END
            boundary=None;break
        for a,result in pair.items():parent.resume(cases[a],result)
        admitted=immutable(cases,k,target['strict'])
        if admitted is None:boundary=target['strict'][0];break
        row['admitted']=admitted
    else:raise RuntimeError('finite consumer slice budget exhausted')
    cells=memory(target['blocks']);inherited=start['target']['inherited_value']
    output=start['target']['registers'][19]
    accesses=[a for r in rows for a in load(args.output/f"slice-{r['slice']:02d}"/'target.json.gz')['accesses']]
    writes=[a for a in accesses if a[0]=='w' and a[2]==output]
    other_writes=[a for r in rows for a in load(args.output/f"slice-{r['slice']:02d}"/'C.json.gz')['accesses']
                  if a[0]=='w' and a[2]==output]
    assert writes==other_writes
    key_address=B+0x76ffb0d;raw,key_proof=section(k,key_address,32);key=raw.split(b'\0',1)[0].decode()
    # The next read is the separately boot-created singleton publication,
    # reached after the existing cached-symbol pool's native miss branch.
    fixes=limits.fixups(k);boolean_reference=fixes[B+0x7e9a248]['target']
    boolean_slot=fixes[boolean_reference]['target']
    if boundary:
        assert boundary==[1,B+0xa15dbec,boolean_slot,8]
        assert all(boolean_slot+j not in cells for j in range(8))
        assert target['frame']['x'][0]==0
    assert writes==[['w',B+0xa15db8c,output,4,'00000000']]
    assert value(cells,inherited+8,4)==0x10001
    save(args.output/'checks.json',dict(status='PASS_APFS_MEDIA_FEATURES',sample='table-512',rows=rows,
         new_words=sum(r['words'] for r in rows),stop=hex(target['stop']),boundary=boundary,
         boundary_name='gOSBooleanTrue from OSBoolean::initialize' if boundary else None,
         boundary_address=hex(boolean_slot) if boundary else None,
         first_key=key,key_address=hex(key_address),key_source=key_proof,
         first_probe='native existing-pool miss returns NULL before symbol-key dictionary lookup',
         caller_returned=not bool(boundary),
         inherited_dictionary=hex(inherited),dictionary_count=value(cells,inherited+0x14,4),
         inherited_reference_word=hex(value(cells,inherited+8,4)),feature_output=hex(output),
         output_writes=writes,final_feature_word=value(cells,output,4),
         completed_parent_words_reexecuted=0,hardware_values_supplied=False,
         opaque_PAC_and_serialized_single_PE_ABI=True))
    print('PASS_APFS_MEDIA_FEATURES',sum(r['words'] for r in rows),hex(target['stop']-B),boundary,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-parent')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-media-features')
    run(p.parse_args())
