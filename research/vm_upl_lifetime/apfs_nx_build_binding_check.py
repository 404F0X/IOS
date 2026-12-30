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
CHECK=('initial_frame','frame','status','stop','strict','instructions','trace',
       'architecture_events','accesses','Device','blocks')


def bind(a,b,root):
    decoder=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    cases=[];raw={};assembly={};members=Counter();stages={}
    for stage,names in STAGES.items():
        folder=root/('apfs-'+stage)
        assert load(folder/'compact.json')['status'].startswith('PASS')
        used=set()
        for profile in ('vm','8g'):
            for name in names.split():
                path=folder/profile/name
                slices=sorted(path.glob('slice-*/source.json'))
                assert slices,(stage,profile,name)
                for i,src in enumerate(slices):
                    assert src.parent.name==f'slice-{i:02d}'
                    assert load(src.parent/'checks.json')['status']=='PASS'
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
    words,members,stages,cases=bind(primary,second,args.root)
    built=template(args.root)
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
    status='PASS_APFS_NX_BUILD_BINDING'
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
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-build-binding')
    run(p.parse_args())
