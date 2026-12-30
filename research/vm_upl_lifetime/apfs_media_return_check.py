"""Hypothesis: the successful empty-features return makes APFS consume its
actual feature output, skip the clear bit2 branch, and issue DKIOCISWRITABLE
through VNOP_IOCTL/specfs/IOMedia using the retained context and saved frames.
The first new semantic input is IOMedia+0x9d. Earlier geometry fixtures gave
the object carrier zero backing, while declaring only block size/getSize and
route inputs; they supplied no writability producer. Expose that byte as
missing at its first query instead of interpreting carrier initialization as
a physical-media attribute. Preserve every established semantic input and
admit only actual KC fixups/literals. Resume A6FA1B8 without replaying old paths.
"""
import argparse
import ctypes as C
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace

import apfs_boolean_check as boolean
import apfs_device_dispatch_check as dispatch
from apfs_boolean_check import media,parent,trans,ACTORS,B,KC,LIVE,HERE,ctor,load,memory,save,value,limits,compressed,select

ENTRY,END,GETTER=(B+x for x in (0xa6fa1b8,0xa6fa7c0,0xa15997c))
MEDIA=parent.count.MEDIA


def image(k):
    words,decoded=parent.image(k);decoder=parent.Cs(parent.CS_ARCH_ARM64,parent.CS_MODE_ARM)
    for lo,hi in dispatch.SPANS+dispatch.context.SPANS+[(0xa6fa1b8,0xa6fa498),(0xa159978,0xa159984)]:
        for pc in range(B+lo,B+hi,4):
            raw=k.word(pc)[0];i=next(decoder.disasm(raw,pc));words[pc]=raw;decoded[pc]=(i.mnemonic,i.op_str)
    return words,decoded


def inputs(root,actor):
    c=boolean.checkpoint(root,actor);assert c['entry']==ENTRY and c['registers'][0]==0
    cells=memory(c['blocks']);field=MEDIA+0x9d
    assert value(cells,c['sp']+0x2c,4)==0
    c.update(carrier_writability_byte=hex(value(cells,field,1)),
         writability_source='unproduced; previous carrier backing is not a declared media attribute',
         resumed_boolean_checkpoint=str(root),completed_boolean_words_reexecuted=0)
    limits.omit(c,field,1)
    assert field not in memory(c['blocks'])
    return c


def reference(lib,c):
    return parent.reference(SimpleNamespace(apfs_parent_reference=lib.apfs_media_return_reference),c)


def zva_writes(target,cases):
    """Keep raw probes in the saved target, compare the architectural bytes."""
    pc=B+0x7fc0c48
    lines=target['trace'].count(pc)
    if not lines:return target
    for c in cases.values():
        profile=c['cpu_profile']
        assert profile['dczid_el0']==4 and profile['zva_el1_allowed']
    writes=[];offset=0;done=0
    for row in target['accesses']:
        if row[1]!=pc:
            assert offset==0
            writes.append(row)
            continue
        op,_,address,n,data=row
        assert (op,n,data)==('w',1,'00')
        if offset==0:
            line=address
            assert line%64==0
        # Unicorn may probe the first byte several times before advancing.
        if offset==1 and address==line:continue
        assert address==line+offset
        writes.append(row)
        offset=(offset+1)%64
        if not offset:done+=1
    assert done==lines and offset==0
    return dict(target,accesses=writes)


def stage(root,index,cases,words,*,end=END,stack_pcs=()):
    folder=root/f'slice-{index:02d}';folder.mkdir(parents=True,exist_ok=True)
    ordinal=cases['target'].get('stop_ordinal',1)
    assert ordinal==cases['C'].get('stop_ordinal',1) and 1<=ordinal<=30000
    for c in cases.values():c.update(name=f'media-return-{index:02d}',return_sentinel=end)
    same=(folder/'target.json.gz').exists() and all(load(folder/f'{a}-input.json.gz')==c for a,c in cases.items())
    if same and (folder/'checks.json').exists() and load(folder/'checks.json')['status']=='PASS':
        saved={a:load(folder/f'{a}.json.gz') for a in ACTORS}
        if not (saved['target']['status']==4 and saved['target']['stop'] in words[0]):
            if parent.frames(cases,saved['target'],saved['C']):return saved
        else:same=False
    save(folder/'checks.json',dict(status='RUNNING'))
    for a,c in cases.items():compressed(folder/f'{a}-input.json.gz',c)
    if same:target=load(folder/'target.json.gz')
    else:target=parent.actual(cases['target'],*words);compressed(folder/'target.json.gz',target)
    translation=folder/'apfs_media_return_translation.inc';translation.write_text(trans.source(*words,target['trace']))
    save(folder/'source.json',[[pc,words[0][pc].hex(),*words[1][pc]] for pc in sorted(set(target['trace']))])
    with TemporaryDirectory() as tmp:
        so=Path(tmp)/'media-return.so'
        subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror','-Wno-unused-function','-O2','-fPIC','-shared',
                        f'-DAPFS_STOP_ORDINAL={ordinal}',
                        '-DAPFS_MEDIA_RETURN_TRANSLATION="'+str(translation.resolve())+'"',
                        str(HERE/'apfs_media_return.c'),'-o',str(so)],check=True)
        result=reference(C.CDLL(str(so)),cases['C']);compressed(folder/'C.json.gz',result)
    # APFS result locals are observable query data despite their stack address.
    _,beats=select.compare_memory(zva_writes(target,cases),result,(ctor.STACK,boolean.SP+0x100),
        stack_pcs=(B+0xa6fa1ec,B+0xa6fa26c,B+0xa15e160)+stack_pcs)
    assert parent.frames(cases,target,result)
    save(folder/'checks.json',dict(status='PASS',words=target['instructions'],stop=hex(target['stop']),
         strict=target['strict'],visible_accesses=beats,active_registers_and_SP=True))
    print(index,target['instructions'],hex(target['stop']-B),target['strict'],flush=True)
    return {'target':target,'C':result}


def checkpoint(root,actor='C'):
    root=Path(root);assert actor in ACTORS
    index=load(root/'checks.json')['rows'][-1]['slice'];folder=root/f'slice-{index:02d}'
    c=load(folder/f'{actor}-input.json.gz');parent.resume(c,load(folder/f'{actor}.json.gz'));return c


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    save(args.output/'experiment.json',dict(hypothesis=__doc__,
         inputs='same-side apfs-boolean callback frame and actual singleton publications',
         input_boundary='IOMedia+0x9d excluded because geometry carrier backing has no writability producer',
         source='KC A6FA1B8 onward; read-only DKIOCISWRITABLE getter A159978..984',
         C_API='apfs_media_return_reference(bus,entry,x,sp,q,nzcv,end,result)'))
    k=KC(args.kernel);words=image(k);cases={a:inputs(args.parent,a) for a in ACTORS}
    start={a:dict(sp=c['sp'],x=list(c['registers'])) for a,c in cases.items()};rows=[]
    for i in range(12):
        pair=stage(args.output,i,cases,words);target=pair['target']
        row=dict(slice=i,words=target['instructions'],stop=hex(target['stop']),strict=target['strict']);rows.append(row)
        for a,result in pair.items():parent.resume(cases[a],result)
        if not target['strict']:assert target['stop']==END;break
        admitted=media.immutable(cases,k,target['strict'])
        if admitted is None:break
        row['admitted']=admitted
    else:raise RuntimeError('finite next-query scope exhausted')
    assert target['strict']==[[1,GETTER,MEDIA+0x9d,1]]
    all_accesses={a:[x for row in rows for x in load(args.output/f"slice-{row['slice']:02d}"/f'{a}.json.gz')['accesses']] for a in ACTORS}
    for a,result in pair.items():
        accesses=all_accesses[a];cells=memory(result['blocks']);x=result['frame']['x'];s=start[a]['sp']
        assert x[0]==MEDIA and x[19]==s+0x28
        assert result['frame']['sp']==s-0x1c0 and x[29]==s-0xa0
        assert ['r',B+0xa6fa1ec,s+0x2c,1,'00'] in accesses
        assert not any(x[0]=='w' and x[2]==start[a]['x'][24]+0x34 for x in accesses)
        assert value(cells,s+0x28,4)==0 and MEDIA+0x9d not in cells
        assert x[30]==B+0xa15db24
        assert [value(cells,s-off) for off in (0x98,0x68,8)]==[B+0x81dfd50,B+0x81d31e8,B+0xa6fa28c]
        assert value(cells,s-0x50)==0x4004641d and value(cells,s-0x38)==start[a]['x'][23]
    save(args.output/'checks.json',dict(status='PASS_APFS_MEDIA_RETURN',rows=rows,
         new_words=sum(row['words'] for row in rows),stop=hex(GETTER),
         boundary=dict(address=hex(MEDIA+0x9d),bytes=1,name='IOMedia writability attribute'),
         feature_bit2=False,next_command='DKIOCISWRITABLE / 0x4004641d',
         next_ioctl_return_pc=hex(B+0xa6fa28c),caller_returned=False,
         initial_carrier_byte=cases['target']['carrier_writability_byte'],
         completed_chain_words_reexecuted=0,hardware_values_supplied=False,
         same_side_frames_and_context=True,active_registers_and_SP=True))
    print('PASS_APFS_MEDIA_RETURN',sum(row['words'] for row in rows),hex(GETTER-B),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-boolean')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-media-return')
    run(p.parse_args())
