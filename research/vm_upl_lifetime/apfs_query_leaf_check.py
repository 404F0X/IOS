"""Walk a retained ResourceFork request into a variable-key APFS root leaf."""
import argparse
import copy
from pathlib import Path
import struct
from types import SimpleNamespace

import apfs_name_select_check as select
import apfs_query_check as query
from apfs_hash_setup_check import ACTORS, B, KC, LIVE
from apfs_name_select_check import THREAD, ctor, load, memory, put, save, value
from apfs_query_check import SP, ROOT, REF, WORK
from vnode_ops_initialize_check import format8_members, section

NODE, CONTEXT = B+0x18670000,B+0x18680000
TOC, KEYS = NODE+0x38,NODE+0x78
SEARCH_SP = SP-0x80-0x120
SEARCH, RETURN = B+0xa7d9c88,B+0xa7e13a4
SPANS = [(0xa79e8a0,0xa79e8cc),(0xa7e0f3c,0xa7e0fe0),(0xa7e1064,0xa7e10d8),
         (0xa7e1174,0xa7e11c8),(0xa7e1388,0xa7e13a4),(0x802dcbc,0x802dd54),
         (0xa7f57bc,0xa7f5848),(0x80280f4,0x8028204),(0xa7d9c88,0xa7d9d70),
         (0xa7d9e00,0xa7d9e60),(0xa7d8404,0xa7d8530),(0xa7a3c40,0xa7a3d84),
         (0xa7a0340,0xa7a0388),(0xa7a03e0,0xa7a03fc),(0xa7a05e4,0xa7a05f4),
         (0xa7a3f80,0xa7a3ff0),(0xa7e13a4,0xa7e13bc),(0xa7e140c,0xa7e1414),
         (0xa7e147c,0xa7e1498),(0xa7e14b0,0xa7e150c),(0xa7e1570,0xa7e1588),
         (0xa7e0fe0,0xa7e1014),(0xa7e1608,0xa7e1690),(0xa7e1728,0xa7e17dc),
         (0xa7d7444,0xa7d7680),(0x7fc0a50,0x7fc0b2c)]
READ_PCS = (0xa7e13a8,0xa7e13b0,0xa7e1570,0xa7e147c,0xa7e14b0,0xa7e14b4,
            0xa7e14b8,0xa7e14bc,0xa7e14c0,0xa7e0fe8,0xa7e0fec,0xa7e0ff0,
            0xa7e164c,0xa7e1758,0xa7e1798,0xa7e179c,0xa7e17b4)
STREAM_RECORD = struct.pack('<HH',1,len(query.data.STREAM))+query.data.STREAM
ARG_PCS = (0xa79e8a0,0xa79e8a4,0xa7e0fb4,0xa7e0fb8,0xa7e0fbc,0xa7e0fc4,
           0xa7e108c,0xa7e1094,0xa7e1098,0xa7e109c,0xa7e10b0,0xa7e10b8,0xa7e1174,
           0xa7e1178,0xa7e1180,0xa7e11b4,0xa7e1398,0xa7e139c)


def fixture(k):
    base = B+0x7004000
    fix = format8_members(SimpleNamespace(data=k.raw,read=lambda a,n:k.raw[a-base:a-base+n]))
    slot = B+0x7f64ef8
    guard = fix[slot]['target']
    blocks = [dict(address=slot,data=guard.to_bytes(8,'little').hex(),source=fix[slot]),
              dict(address=guard,data=bytes(8).hex(),source='software frame guard')]
    for addr in (B+0xa7a0604,B+0xa7a3f54):
        raw,proof = section(k,addr,4)
        blocks.append(dict(address=addr,data=raw.hex(),source=proof))
    return blocks


def inputs(args,a,extras):
    c = load(args.parent/f'{a}-input.json.gz')
    old = load(args.parent/f'{a}.json.gz')
    assert old['stop']==query.FOUND and not old['status']
    x = query.resume(c,a,old)
    assert x[21]==WORK and x[26]==ROOT
    shared = c.get('shared_source')
    if shared:
        # Preserve the mounted run's existing stack guard and globals.
        cells = memory(c['blocks'])
        c['blocks'].extend(block for block in extras if block['address'] not in cells)
        if c.get('decoded_inode'):
            assert value(cells,ROOT+0x24,2)==13 and value(cells,ROOT+8)==CONTEXT
            assert value(cells,ROOT+0xc0)==NODE and value(cells,NODE+0x24,4)==4
            return c
        put(c,ROOT+0x24,13,2)
    else:
        c['blocks'].extend(extras)
    ctor.add(c,CONTEXT,0x80)
    ctor.add(c,NODE,0x1000)
    for addr,n,v in [(ROOT+8,8,CONTEXT),(CONTEXT+0x24,2,13),(ROOT+0xb0,8,0x33000000),
                     (ROOT+0xba,2,0x42),(ROOT+0xc0,8,NODE),(ROOT+0xc8,8,TOC),(ROOT+0xd0,8,KEYS),
                     (ROOT+0x100,8,B+0xa7a3c40),(NODE+0x20,2,3),(NODE+0x2a,2,KEYS-TOC)]:
        put(c,addr,v,n)
    c.update(native_tree=False,leaf_input='explicit variable-key root leaf, mode 13, ordinary shared lock')
    return c


def records(c,rows):
    # Both inputs use the same independently encoded, sorted tree keys.
    offset = 0
    end = NODE+0x1000-40
    put(c,ROOT+0x30,0x1000,4)
    put(c,ROOT+0xd8,end,8)
    used = 0
    for i,(oid,name) in enumerate(rows):
        key = struct.pack('<QH',(4<<60)|oid,len(name)+1)+name+b'\0'
        put(c,TOC+8*i,offset,2)
        put(c,TOC+8*i+2,len(key),2)
        put(c,KEYS+offset,int.from_bytes(key,'little'),len(key))
        offset += (len(key)+7)&~7
        record = STREAM_RECORD if oid==0x12345 and name==b'com.apple.ResourceFork' else struct.pack('<HH4s',2,4,b'data')
        used += (len(record)+7)&~7
        put(c,TOC+8*i+4,used,2)
        put(c,TOC+8*i+6,len(record),2)
        put(c,end-used,int.from_bytes(record,'little'),len(record))
    put(c,NODE+0x24,len(rows),4)
    put(c,NODE+0x2c,offset,2)
    put(c,NODE+0x2e,end-used-KEYS-offset,2)


def read_hit(out,cases,pair,words,lib,*,success_only=False):
    for actor,c in cases.items():
        old = pair[actor]
        c.update(entry=RETURN,blocks=old['blocks'])
        if actor=='target':
            frame = old['frame']
            assert frame['sp']==SEARCH_SP
            c.update(registers=frame['x'],initial_q=frame['q'],initial_nzcv=frame['nzcv']<<28)
        else:
            x = c['registers']
            x[25],x[0] = x[1],old['result']['value']
        assert c['registers'][25:27]==[WORK,ROOT]
    expected_key = struct.pack('<QH',4<<60|0x12345,23)+b'com.apple.ResourceFork\0'
    variants = [('read',0xee0,0)]
    if not success_only:
        variants.append(('short',19,34))
    for name,capacity,error in variants:
        inputs = copy.deepcopy(cases)
        for c in inputs.values():
            assert value(memory(c['blocks']),SP+0x1c,4)==0xee0
            if error:
                put(c,SP+0x1c,capacity,4)
                c.update(explicit_value_capacity=capacity)
        result,_ = query.stage(out,name,inputs,words,lib,B+0xa7e1014,stack=READ_PCS)
        assert result['target']['frame']['x'][0]==result['C']['result']['value']==error
        for row in result.values():
            m = memory(row['blocks'])
            assert value(m,SP+0x18,4)==len(expected_key) and value(m,SP+0x1c,4)==len(STREAM_RECORD)
            assert bytes(m[WORK+i] for i in range(len(expected_key)))==expected_key
            copied = STREAM_RECORD[:capacity]
            assert bytes(m[WORK+0x340+i] for i in range(52))==copied.ljust(52,b'\0')
            assert value(m,ROOT+0xb8,2)==1 and value(m,REF)==2<<40


def run(args):
    out = args.output
    out.mkdir(parents=True,exist_ok=True)
    k = KC(args.kernel)
    lib = query.build(out)
    extras = fixture(k)
    initial = {a:inputs(args,a,extras) for a in ACTORS}
    mixed = bool(initial['C'].get('decoded_inode'))
    words = select.source(k,out,SPANS+[(0xa7a0388,0xa7a03e0)] if mixed else SPANS)
    shared = bool(initial['C'].get('shared_source'))
    assert all(bool(c.get('shared_source'))==shared for c in initial.values())
    ready,cells = query.stage(out,'descend',initial,words,lib,SEARCH,stack=ARG_PCS)
    assert value(cells,ROOT+0xb8,2)==1 and value(cells,THREAD+0x204,4)==2
    assert value(cells,REF)==2<<40
    for a,c in initial.items():
        old = ready[a]
        c.update(entry=SEARCH,blocks=old['blocks'],sp=SEARCH_SP)
        if a=='target':
            f = old['frame']
            assert f['sp']==SEARCH_SP
            c.update(registers=f['x'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
        else:
            x = c['registers']
            x[:5] = [x[26],x[21],old['result']['value'],SEARCH_SP+0x44,SEARCH_SP+0x40]
            x[29],x[30] = SEARCH_SP+0x110,RETURN
        assert c['registers'][:5]==[ROOT,WORK,33,SEARCH_SP+0x44,SEARCH_SP+0x40]
    left = [(0x12344,b'com.apple.ResourceFork'),(0x12345,b'com.apple.FinderInfo')]
    right = [(0x12346,b'com.apple.ResourceFork')]
    exact = (0x12345,b'com.apple.ResourceFork')
    results = {}
    variants = [('present',left+[exact]+right,2,1)]
    if not shared:
        variants[:0] = [('empty',[],0,0),('absent',left+right,2,0)]
    for name,rows,index,found in variants:
        cases = copy.deepcopy(initial)
        if not mixed:
            for c in cases.values():
                records(c,rows)
        pair,cells = query.stage(out,name,cases,words,lib,RETURN,stack=(0xa7d9e24,0xa7d9e3c))
        for row in pair.values():
            m = memory(row['blocks'])
            assert value(m,SEARCH_SP+0x44,4)==index and value(m,SEARCH_SP+0x40,4)==found
        assert pair['target']['frame']['x'][0]==pair['C']['result']['value']==0
        comparisons = pair['target']['trace'].count(B+0xa7d9d40)
        assert comparisons==(2 if rows else 0)
        results[name] = dict(index=index,found=found,comparisons=comparisons)
        if found:
            read_hit(out,cases,pair,words,lib,success_only=shared)
    save(out/'checks.json',dict(results=results,search_stop=hex(RETURN),native_leaf=False,
                                read_stop=hex(B+0xa7e1014),lengths=[33,52],
                                shared_source=shared,
                                **({} if shared else dict(short_capacity=19,short_error=34))))


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--parent',type=Path,default=LIVE/'apfs-query/cached')
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-query-leaf')
    run(parser.parse_args())
