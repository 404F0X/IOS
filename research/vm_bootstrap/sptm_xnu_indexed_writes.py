"""Instance-local indexed equivalent of LoaderBacking.write.

Canonical greedy merging is independent between groups whose row starts lie
on different 4096-byte pages. Rebuild complete start-page groups, including
the start page of an old row cut on the left and the page of a new suffix at
write_end. All changed row starts are then inside the window; outside rows
cannot merge across either boundary. Large old rows are cut only where the
original write cuts them, and their resulting prefixes/suffixes are not split.
"""
from __future__ import annotations
from bisect import bisect_left,bisect_right
from types import MethodType
from sptm_loader_backing import LoaderBacking

PAGE=4096

def _indexed_write(self,address,data):
    data=bytes(data);self._bounds(address,len(data))
    if not data:return
    overlays,starts=self.overlays,self.overlay_starts
    end=address+len(data)
    low_page=address//PAGE
    previous=bisect_right(starts,address)-1
    if previous>=0:
        start,old=overlays[previous]
        if start+len(old)>address:low_page=min(low_page,start//PAGE)
    # end//PAGE deliberately includes the following page when end is exactly
    # page aligned: cutting a large old row may create a suffix starting there.
    lo=bisect_left(starts,low_page*PAGE)
    hi=bisect_left(starts,(end//PAGE+1)*PAGE)
    rows=[]
    for start,old in overlays[lo:hi]:
        stop=start+len(old)
        if stop<=address or start>=end:rows.append((start,old));continue
        if start<address:rows.append((start,old[:address-start]))
        if stop>end:rows.append((end,old[end-start:]))
    rows.append((address,data));rows.sort(key=lambda row:row[0]);merged=[]
    for start,payload in rows:
        if merged and merged[-1][0]+len(merged[-1][1])==start and merged[-1][0]//PAGE==start//PAGE and len(merged[-1][1])+len(payload)<=PAGE:
            old_start,old_data=merged[-1];merged[-1]=(old_start,old_data+payload)
        else:merged.append((start,payload))
    overlays[lo:hi]=merged
    starts[lo:hi]=[row[0]for row in merged]
    stats=self._xnu_indexed_writes_receipt['statistics']
    stats['writes']+=1;stats['window_rows']+=hi-lo
    if hi-lo>stats['max_window_rows']:stats['max_window_rows']=hi-lo

def enable(reader):
    """Bind only this Reader instance; return a JSON-serializable receipt.

    The receipt's statistics update as writes occur. _source/read/_bounds/state
    and the original overlays/overlay_starts list objects remain in place.
    Repeated enable on the same instance returns its existing receipt.
    """
    if getattr(reader.write,'__func__',None)is _indexed_write:
        return reader._xnu_indexed_writes_receipt
    if getattr(reader.write,'__func__',None)is not LoaderBacking.write:
        raise TypeError('expected the original LoaderBacking.write on this instance')
    rows,starts=reader.overlays,reader.overlay_starts
    if len(rows)!=len(starts):raise ValueError('overlay index length mismatch')
    previous=None
    for index,(start,data)in enumerate(rows):
        if starts[index]!=start or not data:raise ValueError('invalid overlay index/empty row')
        if previous is not None:
            old_start,old_data=previous
            if old_start+len(old_data)>start:raise ValueError('overlapping/unsorted overlays')
            if old_start+len(old_data)==start and old_start//PAGE==start//PAGE and len(old_data)+len(data)<=PAGE:
                raise ValueError('input overlays are not canonical')
        previous=(start,data)
    receipt=dict(implementation='instance-local bisect plus complete start-page window',version=1,
        merge_page_bytes=PAGE,initial_overlay_rows=len(rows),
        unchanged_methods=['_source','read','_bounds','state'],
        original_class_modified=False,large_row_prefix_suffix_preserved=True,
        global_scan_per_write=False,fallbacks=0,
        statistics=dict(writes=0,window_rows=0,max_window_rows=0))
    reader._xnu_indexed_writes_receipt=receipt
    reader.write=MethodType(_indexed_write,reader)
    return receipt

def _check(out):
    """One bounded differential run against the unchanged original method."""
    import copy,json,random,time
    from pathlib import Path
    out=Path(out);out.mkdir(parents=True,exist_ok=True)
    base=0x100000
    def plan(capacity=0x40000):
        return dict(allocation_abi=dict(guest_base=base,capacity=capacity,physical_base=0),rows=[
            dict(name='zero-image',base=base,length=0x8000,allocation=0xa000,
                 descriptor=dict(length=0x8000,extents=[],gaps='zero-fill from MachO.prepare_image')),
            dict(name='reserved',base=base+0xc000,length=0x4000,allocation=0x4000,
                 descriptor=dict(length=0x4000,extents=[],gaps='unknown until produced'))])
    def pair(capacity=0x40000,fixture=None):
        original,indexed=LoaderBacking(plan(capacity)),LoaderBacking(plan(capacity))
        if fixture:
            original.overlays=list(fixture);indexed.overlays=list(fixture)
            original.overlay_starts=[row[0]for row in fixture]
            indexed.overlay_starts=[row[0]for row in fixture]
        receipt=enable(indexed)
        assert enable(indexed)is receipt
        assert original.write.__func__ is LoaderBacking.write
        for name in ('_source','read','_bounds','state'):
            assert getattr(original,name).__func__ is getattr(indexed,name).__func__
        return original,indexed,receipt
    def outcome(method,*args):
        try:return ('value',method(*args))
        except Exception as error:
            return ('error',type(error).__name__,str(error),
                    getattr(error,'address',None),getattr(error,'width',None),getattr(error,'reason',None))
    reports=[];total=0
    def scenario(name,operations,fixture=None,capacity=0x40000,reads=()):
        nonlocal total
        original,indexed,receipt=pair(capacity,fixture)
        overlay_id,index_id=id(indexed.overlays),id(indexed.overlay_starts)
        old_ns=new_ns=0
        for step,(address,data)in enumerate(operations):
            start=time.perf_counter_ns();a=outcome(original.write,address,data);old_ns+=time.perf_counter_ns()-start
            start=time.perf_counter_ns();b=outcome(indexed.write,address,data);new_ns+=time.perf_counter_ns()-start
            assert a==b,(name,step,'write outcome',a,b)
            assert original.overlays==indexed.overlays,(name,step,'complete overlay rows')
            assert original.overlay_starts==indexed.overlay_starts,(name,step,'complete start index')
            assert id(indexed.overlays)==overlay_id and id(indexed.overlay_starts)==index_id
            total+=1
        read_results=[]
        for address,width in reads:
            a=outcome(original.read,address,width);b=outcome(indexed.read,address,width)
            assert a==b,(name,'read',hex(address),width,a,b)
            read_results.append(dict(address=hex(address),width=width,result=a[0],detail=a[1]if a[0]=='error'else bytes(a[1]).hex()))
        assert original.state()==indexed.state(),(name,'original serialization')
        reports.append(dict(name=name,operations=len(operations),final_rows=len(indexed.overlays),
            old_write_ns=old_ns,indexed_write_ns=new_ns,old_over_indexed=old_ns/max(1,new_ns),
            reads=read_results,receipt=copy.deepcopy(receipt)))
        original.close();indexed.close()
    scenario('continuous-small-page-groups',[(base+i,bytes([i//8&255])*8)for i in range(0,3*PAGE+32,8)])
    scenario('greedy-group-cascade',[
        (base,b'A'*2500),(base+2500,b'B'*2200),(base+4700,b'C'*2200),
        (base+1000,b'D'*3000),(base+3000,b'E'*1700),(base+4095,b'F'*8),
        (base+2000,b'G'*4097),(base+4096,b'H'*2),(base+700,b'I'*3400)])
    scenario('large-prefix-suffix-and-boundaries',[
        (base+0x300,b'L'*0x16000),(base+0x9500,b'a'*8),
        (base+0x300,b'b'*4),(base+0x162fc,b'c'*8),
        (base+0x170,b'd'*0x4500),(base+0xff8,b'e'*0x1008),
        (base+0x1ffc,b'f'*8),(base+0x3ffc,b'g'*8),
        (base+0x6000,b'h'*0x8000),(base+0x9000,b'i'*8),
        (base+0x2000,b'j'*PAGE),(base+0x2000,b'k'*0x10001)])
    scenario('empty-invalid-and-unknown-source-gap',[
        (base,b''),(base+0x40000,b''),(base-1,b''),(base+0x40001,b''),
        (base-1,b'a'),(base+0x3ffff,b'ab'),
        (base+0x9000,b'known123'),(base+0x9003,b'PATCH'),
        (base+0xbffc,b'crossgap'),(base+0xc020,b'R'*16),
        (base+0x9000,b''),(base+0x7ffc,b'edgeDATA')],
        reads=[(base+4,8),(base+0x7ffc,8),(base+0x9000,8),(base+0x9000,16),
               (base+0x8fff,2),(base+0xa100,8),(base+0xbffc,8),(base+0xc020,16),
               (base+0xc030,1),(base+0x40000,0),(base-1,0)])
    rng=random.Random(0x21c93);operations=[]
    lengths=[0,1,4,8,8,8,8,8,16,31,127,1024,4095,4096,4097,0x6000]
    for i in range(3000):
        width=rng.choice(lengths)
        offset=rng.randrange(0x40000-width+1)
        if i%5==0:offset=min((rng.randrange(0x3c)*PAGE)+rng.choice([0,1,0x7ff,0xff8,0xffc,0xfff]),0x40000-width)
        operations.append((base+offset,rng.randbytes(width)))
    scenario('seeded-overlap-random',operations)
    # A declared canonical fixture isolates the measured 8-byte hot path from
    # quadratic setup work. It has one sparse row on each of 8192 start pages.
    fixture=[(base+i*PAGE,b'fixture8')for i in range(8192)]
    scenario('8192-page-small-write-hot-path',[(base+rng.randrange(8192)*PAGE,rng.randbytes(8))for _ in range(768)],
             fixture=fixture,capacity=8194*PAGE)
    checks=dict(result='PASS_INDEXED_LOADER_WRITES_FULL_CANONICAL_DIFFERENTIAL',
        comparisons=total,scenarios=reports,oracle='unchanged LoaderBacking.write',
        compared_after_every_write=['complete overlays including payloads/grouping','complete overlay_starts','exception outcome','list identity retained for indexed side'],
        compared_at_scenario_end=['original state serialization','selected source/gap/overlay reads'],
        CPU_instructions_executed=0,old_guest_blocks_reexecuted=0)
    (out/'checks.json').write_text(json.dumps(checks,indent=2)+'\n')
    print(checks['result'],total,'write comparisons')
    for row in reports:print(row['name'],row['operations'],'old/indexed',round(row['old_over_indexed'],2),'max window',row['receipt']['statistics']['max_window_rows'])

if __name__=='__main__':
    import argparse
    from pathlib import Path
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,default=Path(__file__).resolve().parents[4]/'sptm-xnu-indexed-writes')
    _check(parser.parse_args().output)
