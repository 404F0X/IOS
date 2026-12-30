"""Replay the selected 21G93 component inputs against the retained 21G101 KC.

These are paired tests of the same software RAM and CPU inputs. They do not
replace that RAM with boot-time 21G101 data. Re-decode from the second image
and run every recorded slice, including intermediate missing-input stops.
"""
import argparse
from collections import Counter
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from apfs_nx_task_check import KC,LIVE,compressed,load,memory,parent,save,select

STAGES={
    'nx-bwrite':'bwrite strategy write',
    'nx-spec':'attached driver mask solid',
    'nx-dk':'formatted kernel-task range',
    'nx-task':'size zone publish factory',
    'nx-task-join':'size zone publish',
    'nx-ledger':'pending published enter ledger',
    'nx-counter':'permanent-zone counter-zone counter-view counter-allocated',
    'nx-pmap':'call retain zone-read request zone initial',
    'nx-asid':'allocated page-request inherited-return interrupt-state',
    'nx-pmap-unwind':'free-id released zeroed returned drop-reference cleanup',
    'nx-task-failure':'counter ledger template returned',
    'nx-page-grab':'irq-masked vm-request dequeue',
    'nx-descriptor':'allocated virtual-entry initialize',
    'nx-mapper':'cold-unknown software-zero-writer no-system-mapper',
    'nx-mapper-platform':'snapshot-query-policy',
    'nx-mapper-lock':'constructor policy-unlocked policy-wakeup descriptor',
}
DESCRIPTOR_STAGES={
    'nx-map-range':'publication query span reserve',
    'nx-descriptor-finish':'finish',
    'nx-descriptor-prepare':'prepare wire tag unbound-stack classify',
    'nx-dynamic-buffer':'ready output bwrite write strategy solid mask attached driver range',
    'nx-wire-layout':'static built request',
    'nx-static-lookup':'query',
    'nx-upl-miss':'reader miss unwind',
    'nx-upl-resident':'found object',
    'nx-iopl':'context created published',
    'nx-iopl-return':'filled released prepared dispatch',
    'nx-media-write':'access initialized rejected cleanup mask published provider generation',
    'nx-iopl-complete':'commit committed disposed returned',
    'nx-descriptor-release':'release log logged result',
    'nx-biodone':'callback remove release detach disk dispatch apfs window second',
    'nx-second-window':('attach allocated copied range media rejected completed released '
                        'window drain ioctl synchronize status errno transaction'),
    'nx-freeze-return':'unlock clear wake waitq resumed error log returned',
    'nx-mount-return':('retained lookup found released missing-zone ready scan volume '
                       'apsb scanned published returned'),
}
VOLUME_STAGES={
    'nx-volume-enter':('index args-view args-zone allocated mode entry held clock clocked '
                       'notice publish success retry busy dev mounting'),
    'nx-volume-log':('named ready kernproc sparse self found names format logged '
                     'media match dictionary lookup released missing'),
    'nx-volume-unwind':('eligibility device empty lookup rejected diagnostics flags '
                        'decremented freed cleanup unmount'),
    'nx-volume-release':'closed sync not-open errno waitq awake remove uuid class',
    'nx-volume-vfs-return':('published string matched drop dropped list lock initialized '
                            'cleaned returned'),
}
LOOKUP_STAGES={
    'nx-volume-path':'volume-entry volume control-entry control',
    'nx-volume-register':'lock initialized allocate linked cold ready open nameidata inner',
    'nx-volume-lookup':('get ref opened device matched mount callback checked put level released '
                        'publish published returned selected entry'),
}
REGISTERED_STAGES={
    'nx-volume-registered':('mounted media absent rejected rollback unmount closed sync '
                            'not-open errno waitq awake remove uuid class published match '
                            'listed last io-state bsd-state container'),
}
DETACH_STAGES={
    'nx-volume-detach':('defrag reaper closing ready dispose buffers manager tree-case tree '
                        'device-view device cache'),
}
DRAIN_STAGES={
    'nx-volume-drain':{
        'vm':('free11 free11-view descD descB free12 free12-view desc1 array '
              'freeD freeD-view freeB freeB-view magazine'),
        '8g':('descB free12 free12-view free11 free11-view descD desc1 array '
              'freeB freeB-view magazine'),
    },
}
RECIRCULATE_STAGES={
    'nx-volume-recirculate':{
        'vm':('replaced extent sm-case spaceman record nx-case container aux cache returned close'),
        '8g':('replaced extent sm-case spaceman volume-case volume record nx-case container '
              'aux cache returned close'),
    },
}
CLOSE_STAGES={
    'nx-volume-close':('open-count ordinal spec stock locked unlocked flushed route driver '
                       'missing-lock driver-locks client ok-closed ok-unlinked ok-released ok-return '
                       'error-closed error-unlinked error-released error-return'),
}
CHECK=('initial_frame','frame','status','stop','strict','instructions','trace',
       'architecture_events','accesses','Device','blocks')


def bind(a,b,root,selected=STAGES):
    decoder=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    cases=[];raw={};assembly={};members=Counter();stages={}
    for stage,names in selected.items():
        folder=root/('apfs-'+stage)
        assert load(folder/'compact.json')['status'].startswith('PASS')
        used=set()
        for profile in ('vm','8g'):
            sequence=names[profile] if isinstance(names,dict) else names
            for name in sequence.split():
                path=folder/profile/name
                record=load(path/'checks.json')['rows']
                slices=[path/f"slice-{r['slice']:02d}"/'source.json' for r in record]
                assert slices,(stage,profile,name)
                for i,src in enumerate(slices):
                    assert src.parent.name==f'slice-{i:02d}'
                    check=load(src.parent/'checks.json')
                    assert check['status']=='PASS' and check['stop']==record[i]['stop']
                    assert check['words']==record[i]['words'] and check['strict']==record[i]['strict']
                    cases.append((stage,profile,src.parent))
                    for pc,h,*_ in load(src):
                        used.add(pc)
                        if pc in raw:
                            assert raw[pc].hex()==h
                            continue
                        x,old=a.word(pc);y,new=b.word(pc)
                        assert x==y==bytes.fromhex(h),(stage,hex(pc),x,y,h)
                        assert old['member']==new['member'],hex(pc)
                        ins=next(decoder.disasm(y,pc))
                        raw[pc]=y;assembly[pc]=(ins.mnemonic,ins.op_str)
                        members[new['member']]+=1
        stages[stage]=dict(unique_words=len(used),slices=0,instructions=0,accesses=0)
    return (raw,assembly),members,stages,cases


def template(root):
    a,b=[root/('apfs-nx-ledger-template'+suffix) for suffix in ('','-21G101')]
    x,y=load(a/'compact.json'),load(b/'compact.json')
    assert x==y
    u,v=load(a/'zone-entry.json.gz'),load(b/'zone-entry.json.gz')
    for field in ('entry','registers','initial_q','initial_nzcv','sp','ledger_allocations'):
        assert u[field]==v[field],field
    assert memory(u['blocks'])==memory(v['blocks'])
    return dict(entries=x['count'],bytes=x['bytes'],zone_request=x['request'],
        instructions=x['steps'],sfi_instructions=x['sfi']['instructions'],
        final_frame_and_declared_ram_equal=True)


def run(args):
    primary=KC(args.kernel);second=KC(args.retained)
    assert primary.raw!=second.raw
    selected={'task':STAGES,'descriptor':DESCRIPTOR_STAGES,'volume':VOLUME_STAGES,
              'lookup':LOOKUP_STAGES,'registered':REGISTERED_STAGES,
              'detach':DETACH_STAGES,'drain':DRAIN_STAGES,
              'recirculate':RECIRCULATE_STAGES,'close':CLOSE_STAGES}[args.scope]
    label='build' if args.scope=='task' else args.scope
    if args.output is None:
        args.output=args.root/f'apfs-nx-{label}-binding'
    words,members,stages,cases=bind(primary,second,args.root,selected)
    built=template(args.root) if args.scope=='task' else None
    print(len(cases),'slices',len(words[0]),'distinct instruction addresses',flush=True)
    rows=[];profiles=Counter()
    for stage,profile,folder in cases:
        c=load(folder/'target-input.json.gz')
        expected=load(folder/'target.json.gz')
        actual=parent.actual(c,*words)
        for key in CHECK:
            assert expected[key]==actual[key],(folder,key,hex(actual['stop']),actual['strict'])
        r=stages[stage];r['slices']+=1;r['instructions']+=actual['instructions']
        r['accesses']+=len(actual['accesses'])
        profiles[profile]+=1
        rows.append(dict(path=str(folder.relative_to(args.root)),steps=actual['instructions'],
            stop=hex(actual['stop']),status=actual['status'],accesses=len(actual['accesses'])))
    status=f'PASS_APFS_NX_{label.upper()}_BINDING'
    args.output.mkdir(parents=True,exist_ok=True)
    compressed(args.output/'words.json.gz',[[pc,w.hex()] for pc,w in sorted(words[0].items())])
    save(args.output/'compact.json',dict(status=status,profiles=profiles,
        unique_instruction_addresses=len(words[0]),members=members,stages=stages,
        replayed_slices=len(rows),compared=CHECK,ledger_template=built,
        total_instructions=sum(r['steps'] for r in rows),ordered_accesses=sum(r['accesses'] for r in rows),
        inputs='saved 21G93 component RAM, software CPU and explicit external inputs',
        code='21G101 words and decoding at matched executable member addresses',
        whole_kernel_equal=False,native_boot=False,hardware_input=False,results=rows))
    print(status,dict(profiles),sum(r['steps'] for r in rows),sum(r['accesses'] for r in rows),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--retained',type=Path,default=Path('../recovered-artifacts/vm-vfs-upl/evidence/target/kernelcache.macho'))
    p.add_argument('--root',type=Path,default=LIVE)
    p.add_argument('--scope',choices=('task','descriptor','volume','lookup','registered','detach','drain','recirculate','close'),default='task')
    p.add_argument('--output',type=Path)
    run(p.parse_args())
