"""Carry the decoded record, source lock and existing empty vnode through v_data publication."""
import argparse
from pathlib import Path
from tempfile import TemporaryDirectory

import apfs_name_handoff_check as names
import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
import apfs_query_decode_check as decode
import apfs_resource_name as fmt
import vnode_mount_handoff_check as mount
from apfs_hash_setup_check import ACTORS, B, KC, LIVE
from apfs_name_select_check import INODE, THREAD, SCRATCH, ctor, compressed, load, memory, prepare, save, value
from apfs_outer_key_check import FP, INNER
from apfs_query_publish_check import DECISION, data, resume

EXPECTED = b'NO-NAME/..namedfork/rsrc'
NAME = [(0xa70938c,0xa709414),(0xa70979c,0xa7097a8)]
INITIALIZE = B+0x81a9158


def name_input(args,actor):
    c = resume(args.parent,actor,DECISION,INNER)
    if actor=='C':
        x = c['registers']
        x[27] = x[0]
        x[23] = x[20]
        x[20] = load(args.caller/'C-input.json.gz')['registers'][20]
    x = c['registers']
    assert x[25:30]==[INODE,INNER+0xf0,data.RECORD,ctor.NODE,FP]
    return c


def format_name(args,inputs,selected):
    out = args.output/'format'
    out.mkdir(parents=True,exist_ok=True)
    with TemporaryDirectory() as tmp:
        k,library,words,ops,_ = fmt.build(args.kernel,args.source_map,Path(tmp))
        template = fmt.cases(k)[0]
        # The caller already carries the guard at the format-8 target.
        template['blocks'] = [b for b in template['blocks'] if b['address']!=fmt.GUARD]
        cases,results = {},{}
        for a in ACTORS:
            c = names.format_input(inputs[a],selected[a],template,a,EXPECTED)
            scratch = inputs[a].get('reused_scratch',SCRATCH)
            assert c['registers'][:2]==[scratch,1024]
            c['writable'] = [[scratch,scratch+1024],[ctor.STACK,INNER]]
            c['software_canary'] = dict(address=fmt.GUARD,value=value(memory(c['blocks']),fmt.GUARD),
                                        origin='retained query guard')
            cases[a] = c
            compressed(out/f'{a}-input.json.gz',c)
            row = fmt.original(c,words,ops) if a=='target' else fmt.reference(library,c,words)
            compressed(out/f'{a}.json.gz',row)
            results[a] = row
    t,g = results['target'],results['C']
    for key in ('frame','trace','accesses','architecture_events'):
        assert t[key]==g[key],key
    assert not g['status'] and not g['strict'] and not g['errors'] and g['result']['returned']
    assert t['instructions']==g['result']['retired']
    for a,row in results.items():
        c = cases[a]
        assert row['stop']==select.WRITEBACK and row['frame']['sp']==INNER
        assert row['frame']['x'][19:30]==c['registers'][19:30]
        assert row['frame']['x'][0]==len(EXPECTED)
        # Existing private spill bytes can differ. Replay every write on that
        # actor's own initial memory and compare the complete final image.
        m = memory(c['blocks'])
        for mode,pc,addr,n,raw in row['accesses']:
            if mode=='w':
                m.update(enumerate(bytes.fromhex(raw),addr))
            else:
                assert bytes(m[addr+i] for i in range(n))==bytes.fromhex(raw),hex(pc)
        assert memory(row['blocks'])==m
        scratch = c['registers'][0]
        assert bytes(m[scratch+i] for i in range(len(EXPECTED)+1))==EXPECTED+b'\0'
    save(out/'checks.json',dict(words=t['instructions'],accesses=len(t['accesses']),
                                 path=EXPECTED.decode(),stop=hex(t['stop'])))
    print('format',t['instructions'],EXPECTED,flush=True)
    return results


def prepare_name(args,cases,words,lib):
    selected,m = outer.stage(args.output,'name',cases,words,lib,prepare.reference,fmt.ENTRY,
                             pending=True,private_end=INNER,retired_stack=(INNER,ctor.SP-0x60))
    assert value(m,INNER)==fmt.FALLBACK and value(m,INNER+8)==fmt.SUFFIX
    formatted = format_name(args,cases,selected)
    for a,c in cases.items():
        row = formatted[a]
        f = row['frame']
        c.update(blocks=row['blocks'],registers=f['x'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28,
                 entry=select.WRITEBACK,sp=INNER)
        base = Path('C') if a=='C' else Path()
        source = args.ops/base/f'apfs-registration-{a}.json.gz'
        c['blocks'].append(names.produced_bytes(source,names.OPS,8,B+0x81d0458,B+0x81d0458))


def construct(args,cases,words,lib):
    out = args.output
    prepare_name(args,cases,words,lib)
    def stage(name,end,code,*,pending=False):
        return outer.stage(out,name,cases,code,lib,prepare.reference,end,pending=pending,
                           private_end=INNER,retired_stack=(INNER,ctor.SP-0x60))
    prefix = ({pc:w for pc,w in words[0].items() if pc!=INITIALIZE},words[1])
    ready,m = stage('params',INITIALIZE,prefix,pending=True)
    assert value(m,INNER+0xa0)==mount.VP and value(m,INNER+0xf0)==mount.MP
    assert value(m,FP-0x80,4)==len(EXPECTED) and value(m,THREAD+0x204,4)==2
    for a,c in cases.items():
        row = ready[a]
        call = row['pending'][-1] if a=='target' else row['result']['pending']
        c.update(entry=INITIALIZE,blocks=row['blocks'],initial_q=bytes(512).hex(),initial_nzcv=0,
                 registers=call['arguments'][:4]+[0]*26+[call['return_pc']])
    pair,m = stage('vnode',mount.publish.END,words)
    assert value(m,mount.VP+0xd0)==value(m,names.OPS) and value(m,mount.VP+0x70,2)==1
    assert value(m,mount.VP+0xe0)==ctor.NODE and value(m,INNER+0xa0)==0
    assert value(m,INODE+0xac,4)==value(m,ctor.NODE+0xac,4)==value(m,THREAD+0x4a0,4)
    assert value(m,THREAD+0x204,4)==2
    # 8036188 reuses the retired query frame. The constructor owns this slot.
    decode.check_record(m,data.RECORD,slot=FP-0x68)
    return pair,m


def run(args):
    out = args.output
    out.mkdir(parents=True,exist_ok=True)
    lib = select.build(out)
    words = select.source(KC(args.kernel),out,NAME+mount.PREFIX)
    cases = {a:name_input(args,a) for a in ACTORS}
    pair,m = construct(args,cases,words,lib)
    save(out/'checks.json',dict(stop=hex(pair['C']['stop']),vnode=hex(mount.VP),node=hex(ctor.NODE),
                                 record=hex(data.RECORD),thread_locks=2,native_empty_vnode=False))


if __name__=='__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--source-map',type=Path,default=fmt.SOURCE_MAP)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-query-publish/publish')
    p.add_argument('--caller',type=Path,default=LIVE/'apfs-outer-key/query-request')
    p.add_argument('--ops',type=Path,default=Path('../../vfs-vnode-ops-initialize'))
    p.add_argument('--output',type=Path,default=LIVE/'apfs-query-vnode')
    run(p.parse_args())
