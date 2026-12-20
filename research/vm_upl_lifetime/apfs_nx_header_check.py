"""Compare normal NXSB consumption with KC instructions on strict separate Buses.

The real 21G101 block comes only from SystemImage's existing offline cache.
The A70E9F8 object checksum is a separate natural call boundary. This unit
can resume its actual success frame at A70EC2C without replacing its return.
"""
import argparse
import copy
import ctypes as C
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

from apfs_device_caller_check import add_words
from apfs_media_return_check import (ACTORS, B, HERE, KC, LIVE, compressed,
    ctor, load, memory, parent, save, select, value)
from apfs_parent_translate import source

ENTRY, CHECKSUM, FIELDS, LOG = (B+p for p in
    (0xa70ebc0, 0xa70e9f8, 0xa70ec2c, 0xa70ee10))
RETURN = B+0xa7eb3a4
SPANS = [(0xa70eae8, 0xa70ee68)]
OUTPUT = LIVE/'apfs-nx-header'


def image(k):
    return add_words(k, ({}, {}), SPANS)


def build(root, k=None):
    """Return (lib, words); generated files stay below the caller's output."""
    root=Path(root); root.mkdir(parents=True, exist_ok=True)
    words=image(k or KC(select.KERNEL))
    translation=root/'apfs_nx_header_translation.inc'
    translation.write_text(source(*words, words[0]))
    save(root/'source.json', [[pc, raw.hex(), *words[1][pc]]
         for pc, raw in words[0].items()])
    so=root/'apfs_nx_header.so'
    subprocess.run(['gcc', '-std=c11', '-Wall', '-Wextra', '-Werror',
        '-Wno-unused-function', '-O2', '-fPIC', '-shared',
        '-DAPFS_NX_HEADER_TRANSLATION="'+str(translation.resolve())+'"',
        str(HERE/'apfs_nx_header.c'), '-o', str(so)], check=True)
    return C.CDLL(str(so.resolve())), words


def stage(root, name, cases, words, lib, end):
    """Compare one slice; mutate only each case's declared stop/name."""
    folder=Path(root)/name; folder.mkdir(parents=True, exist_ok=True)
    for a,c in cases.items():
        c.update(name=name, return_sentinel=end)
        compressed(folder/f'{a}-input.json.gz', c)
    t=parent.actual(cases['target'], *words)
    g=parent.reference(SimpleNamespace(apfs_parent_reference=
        lib.apfs_nx_header_reference), cases['C'])
    pair=dict(target=t, C=g)
    for a,row in pair.items(): compressed(folder/f'{a}.json.gz', row)
    _,beats=select.compare_memory(t, g)
    assert parent.frames(cases, t, g)
    report=dict(words=t['instructions'], accesses=beats, stop=hex(t['stop']),
        strict=t['strict'], active_registers_and_SP=True)
    save(folder/'checks.json', report)
    return pair, report


def advance(cases, pair):
    out=copy.deepcopy(cases)
    for a,row in pair.items(): parent.resume(out[a], row)
    return out


def prefix(root, cases, k=None):
    """A70EBC0 -> A70E9F8. Return pair, resumable cases, and report."""
    for c in cases.values():
        assert c['entry']==ENTRY and c['registers'][1:3]==[4096, 0]
    lib,words=build(Path(root)/'build', k)
    pair,report=stage(root, 'prefix', cases, words, lib, CHECKSUM)
    assert not pair['target']['strict'] and pair['target']['stop']==CHECKSUM
    out=advance(cases, pair)
    for a,c in out.items():
        assert c['registers'][0]==cases[a]['registers'][0]
        assert c['registers'][1:3]==[4096, 0]
        assert c['registers'][30]==B+0xa70ec28
        assert c['sp']==cases[a]['sp']-0x90
        compressed(Path(root)/f'checksum-{a}.json.gz', c)
    return pair,out,report


def fields(root, cases, k=None):
    """Continue real checksum-success frames at A70EC2C to their saved LR."""
    for c in cases.values():
        assert c['entry']==FIELDS and c['registers'][0]==0
    returns={value(memory(c['blocks']), c['sp']+0x88)
             for c in cases.values()}
    assert len(returns)==1
    end=returns.pop()
    lib,words=build(Path(root)/'build', k)
    pair,report=stage(root, 'fields', cases, words, lib, end)
    assert pair['target']['stop']==end and not pair['target']['strict']
    out=advance(cases, pair)
    for a,c in out.items():
        assert c['registers'][0]==0
        assert c['sp']==cases[a]['sp']+0x90
        header=cases[a]['registers'][19]
        before,after=memory(cases[a]['blocks']),memory(c['blocks'])
        assert all(before[header+i]==after[header+i] for i in range(4096))
        compressed(Path(root)/f'{a}.json.gz', c)
    c=cases['target'];m=memory(c['blocks']);h=c['registers'][19]
    observed={name:value(m,h+offset,n) for name,offset,n in (
        ('oid',0x8,8),('xid',0x10,8),('type',0x18,4),('subtype',0x1c,4),
        ('block_size',0x24,4),('block_count',0x28,8),('incompatible',0x40,8),
        ('next_oid',0x58,8),('checkpoint_descriptor_blocks',0x68,4),
        ('checkpoint_data_blocks',0x6c,4),('checkpoint_descriptor_base',0x70,8),
        ('checkpoint_data_base',0x78,8),('checkpoint_descriptor_next',0x80,4),
        ('checkpoint_data_next',0x84,4),('checkpoint_descriptor_index',0x88,4),
        ('checkpoint_descriptor_length',0x8c,4),('checkpoint_data_index',0x90,4),
        ('checkpoint_data_length',0x94,4),('spaceman_oid',0x98,8),
        ('object_map_oid',0xa0,8),('maximum_filesystems',0xb4,4))}
    save(Path(root)/'fields.json',dict(fields=observed,return_pc=hex(end),
        result=0,header_unchanged=True,source='actual checksum-success frame'))
    return pair,out,report


def nxsb():
    sys.path.insert(0, str(HERE.parent/'recovery'))
    from apfs_system_volume import check_object
    # Exported by the parent from SystemImage(ROOT, OUT, False).block(0, 1).
    block=(LIVE/'apfs-volume-image/21G101-NXSB.bin').read_bytes()
    check_object(block)
    assert len(block)==4096 and block[32:36]==b'NXSB'
    return block


def fixture(block, length=4096):
    """Explicit standalone function ABI, with no media/device return input."""
    address=B+0x1d600000; sp=0x9f01000
    x=[0]*31; x[:3]=[address, length, 0]; x[30]=RETURN
    c=dict(entry=ENTRY, registers=x, sp=sp, blocks=[], profile=1,
        initial_q=bytes(512).hex(), initial_nzcv=0x20000000, architecture={},
        return_sentinel=RETURN, unicorn_cpu_model=3,
        cpu_profile=dict(dczid_el0=4,zva_el1_allowed=True,native_observation=False),
        provenance='ordinary standalone NXSB function ABI; offline 21G101 block')
    ctor.add(c, sp-0x1000, 0x2000, 0xcc)
    c['blocks'].append(dict(address=address, data=block.hex()))
    if length>len(block): ctor.add(c,address+len(block),length-len(block),0xcc)
    return {a:copy.deepcopy(c) for a in ACTORS}


def standalone(root, k, block):
    lib,words=build(root/'build', k); reports=[]
    samples=[('cached-4096', block, 4096, CHECKSUM, None),
        ('short-buffer', block, 2048, RETURN, 22),
        ('wrong-magic', block[:32]+b'APSB'+block[36:], 4096, RETURN, 79),
        ('larger-buffer', block, 8192, RETURN, 0)]
    for name,data,length,end,result in samples:
        cases=fixture(data,length)
        pair,r=stage(root,name,cases,words,lib,end)
        t=pair['target']; assert not t['strict'] and t['stop']==end
        if result is not None:
            assert t['frame']['x'][0]==result
            assert t['frame']['sp']==cases['target']['sp']
        else:
            assert t['frame']['sp']==cases['target']['sp']-0x90
        reports.append(dict(case=name,result=result,**r))
    return reports


def field_controls(root, k, block):
    """Exercise field predicates with an explicitly larger available buffer.

    A70EC1C naturally selects the field-only path when W1 differs from the
    on-disk block size. These are function ABI controls; no checksum result
    or checksum-success frame is injected into the real 4096-byte caller.
    """
    lib,words=build(root/'build', k); reports=[]
    for name,offset,n,v in [('next-oid',0x58,8,1023),
                          ('checkpoint-index',0x80,4,0xffffffff),
                          ('object-map-oid',0xa0,8,0),
                          ('maximum-filesystems',0xb4,4,101)]:
        data=bytearray(block);data[offset:offset+n]=v.to_bytes(n,'little')
        cases=fixture(data,8192)
        pair,r=stage(root,name,cases,words,lib,LOG)
        t=pair['target']
        assert t['stop']==LOG and not t['strict']
        assert t['frame']['x'][8]==249
        reports.append(dict(case=name,field_offset=hex(offset),
            log_line=249,checksum_result_supplied=False,**r))
    cases=fixture(block,8192)
    for c in cases.values(): parent.limits.omit(c,c['registers'][0]+0x28,8)
    pair,r=stage(root,'missing-block-count',cases,words,lib,RETURN)
    assert pair['target']['strict']==[[1,B+0xa70ec88,B+0x1d600028,8]]
    reports.append(dict(case='missing-block-count',**r))
    return reports


def run(args):
    k=KC(args.kernel); block=nxsb(); root=args.output
    root.mkdir(parents=True,exist_ok=True)
    (root/'21G101-NXSB.bin').write_bytes(block)
    reports=[]
    if args.phase in ('standalone','all'):
        reports.extend(standalone(root/'standalone', k, block))
    if args.phase in ('controls','all'):
        reports.extend(field_controls(root/'controls', k, block))
    if args.phase in ('prefix','all') and args.parent:
        cases={a:load(args.parent/f'hit-{a}.json.gz') for a in ACTORS}
        for c in cases.values():
            m=memory(c['blocks']); h=c['registers'][0]
            assert bytes(m[h+i] for i in range(4096))==block
        _,_,r=prefix(root/'w1', cases, k)
        reports.append(dict(case='actual-caller-prefix',**r))
    if args.phase in ('fields','all') and args.checksum:
        cases={a:load(args.checksum/f'{a}.json.gz') for a in ACTORS}
        _,_,r=fields(root/'w1', cases, k)
        reports.append(dict(case='actual-checksum-fields',**r))
    status='PASS_APFS_NX_HEADER'
    save(root/(args.phase+'-compact.json'),dict(status=status,reports=reports,
        checksum_boundary=hex(CHECKSUM),fields_entry=hex(FIELDS),
        checksum_return_synthesized=False,hardware_input=False))
    print(status,len(reports),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--output',type=Path,default=OUTPUT)
    p.add_argument('--phase',choices=('standalone','controls','prefix','fields','all'),
        default='standalone',help='run only the requested checks; preserve earlier evidence')
    p.add_argument('--parent',type=Path,help='directory with hit-{target,C}.json.gz')
    p.add_argument('--checksum',type=Path,help='directory with actual A70EC2C frames')
    args=p.parse_args()
    if args.phase=='prefix' and not args.parent: p.error('--phase prefix needs --parent')
    if args.phase=='fields' and not args.checksum: p.error('--phase fields needs --checksum')
    run(args)
