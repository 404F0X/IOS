"""Check new sparse loader backing against saved original-source byte windows."""
from __future__ import annotations
import argparse,json
from pathlib import Path
from sptm_loader_backing import LoaderBacking,Unbacked

ROOT=Path(__file__).resolve().parents[2]
RESULT_ROOT=ROOT.parents[1]

def save(path,value):
    path.write_text(json.dumps(value,indent=2)+'\n')

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--plan',type=Path,default=RESULT_ROOT/'sptm-loader-plan/large-prefix.json')
    p.add_argument('--samples',type=Path,default=RESULT_ROOT/'sptm-loader-plan/source-original-samples.json')
    p.add_argument('--output',type=Path,default=RESULT_ROOT/'sptm-loader-backing')
    a=p.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=True)
    save(out/'experiment.json',dict(
        hypothesis='full source slices remain readable through sparse file extents; reservations and padding remain unknown until an actual bounded write',
        expected='saved original prepare_image/bundle windows match; DT, padding, first missing runtime row and capacity retain exact faults; overlapping explicit writes preserve neighboring source bytes',
        reject='manufactured reserved bytes, implicit capacity growth, missing source bytes, or overlay corruption'))
    plan=json.loads(a.plan.read_text());samples=json.loads(a.samples.read_text())
    rows={r['name']:r for r in plan['rows']};backing=LoaderBacking(plan)
    observations=[];faults=[];writes=[]
    def expect_unknown(label,address,width,reason):
        try:backing.read(address,width)
        except Unbacked as e:
            assert e.reason==reason,(label,e.reason,reason)
            event=dict(label=label,address=address,width=width,fault_address=e.address,fault_width=e.width,reason=e.reason)
            faults.append(event);return event
        raise AssertionError((label,'unexpected readable bytes',hex(address),width))
    try:
        for sample in samples:
            row=rows.get(sample['name'])
            if row is None:continue
            expected=bytes.fromhex(sample['data']);address=row['base']+sample['offset']
            actual=backing.read(address,len(expected));assert actual==expected,(sample['name'],sample['offset'])
            observations.append(dict(name=sample['name'],offset=sample['offset'],address=address,
                data=actual.hex(),source_function=sample['source_function']))
        assert observations and {r['name']for r in plan['rows']if r['length']and r['name']!='DeviceTree'}<={o['name']for o in observations}
        save(out/'original-source-window-comparisons.json',observations)

        trust=rows['TrustCache'];padding=trust['base']+trust['length']
        assert trust['allocation']>trust['length']
        expect_unknown('TrustCache allocation padding',padding,1,'unwritten alignment padding')
        # A read crossing a known/unknown boundary must retain the first bad byte.
        crossing=expect_unknown('source to allocation padding',padding-8,16,'unwritten alignment padding')
        assert crossing['fault_address']==padding
        dt=rows['DeviceTree'];expect_unknown('reserved DeviceTree',dt['base'],1,'runtime or reserved bytes not produced')
        frontier=backing.base+plan['used']
        assert plan['next_required_input']=='RTBuddySeg'
        expect_unknown('first missing runtime RTBuddySeg',frontier,1,'no produced loader row')
        expect_unknown('capacity end',backing.base+backing.capacity,1,'outside explicit physical capacity')
        expect_unknown('before load arena',backing.base-1,1,'outside explicit physical capacity')

        # Overlay behavior is new backing functionality. This local write probe
        # is separate from the untouched loader plan and source-window results.
        row=rows['SPTM-ro'];address=row['base'];before=backing.read(address,96)
        expected=bytearray(before)
        for offset,payload in ((16,b'loader-write-A'),(20,b'overlap'),(29,b'adjacent'),(8,b'prefix')):
            backing.write(address+offset,payload);expected[offset:offset+len(payload)]=payload
            writes.append(dict(kind='analysis backing write probe',address=address+offset,data=payload.hex()))
        assert backing.read(address,96)==expected
        assert backing._source(address,96)==before

        # Written bytes in a reservation become known; unwritten neighbors do not.
        payload=b'PREFIX-ADT-WRITE-PROBE'
        backing.write(dt['base']+16,payload);writes.append(dict(kind='analysis reserved-byte write probe',address=dt['base']+16,data=payload.hex()))
        assert backing.read(dt['base']+16,len(payload))==payload
        expect_unknown('untouched reserved prefix',dt['base']+15,1,'runtime or reserved bytes not produced')
        expect_unknown('untouched reserved suffix',dt['base']+16+len(payload),1,'runtime or reserved bytes not produced')

        # Exercise split, cross-page and same-page coalescing with a small oracle
        # buffer. No final DT or original completed machine state is installed.
        start=dt['base']+0x1000;oracle=bytearray(0x1100)
        backing.write(start,oracle)
        for offset,payload in ((0xff8,b'cross-page-abcdefghijklmnop'),(0x1000,b'override'),(0xff0,b'left-edge'),(0x80,b'one'),(0x83,b'two')):
            backing.write(start+offset,payload);oracle[offset:offset+len(payload)]=payload
            writes.append(dict(kind='analysis overlay split/coalescing probe',address=start+offset,data=payload.hex()))
        assert backing.read(start,len(oracle))==oracle
        saved=backing.state()
        try:backing.write(backing.base+backing.capacity-1,b'XX')
        except Unbacked as e:assert e.reason=='outside explicit physical capacity'
        else:raise AssertionError('write grew capacity')
        assert backing.state()==saved
        save(out/'write-probes.json',writes);save(out/'strict-boundaries.json',faults)
        save(out/'backing-after-analysis-writes.json',saved)
        result=dict(status='PASS_SOURCE_BOUND_SPARSE_BACKING',source_plan=str(a.plan.resolve()),
            source_samples=str(a.samples.resolve()),source_windows=len(observations),
            compared_source_bytes=sum(len(bytes.fromhex(o['data']))for o in observations),
            produced_rows=len(rows),payload_prefix=plan['used'],strict_faults=len(faults),write_probes=len(writes),
            original_source_executions=0,old_experiments_reexecuted=0,whole_RAM_materialized=False,
            final_boot_DT_written=False,native_boot_admission=False)
        save(out/'checks.json',result);print(result)
    finally:backing.close()

if __name__=='__main__':main()
