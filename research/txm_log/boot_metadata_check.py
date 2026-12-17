"""Sparse startup metadata on each C image, checked against the guest read sequence."""
from contextlib import closing
import ctypes as C
from pathlib import Path
import tempfile

import cold_check as cold
from cold_check import U,I,log,load,write,LoaderBacking
from boot_metadata_target import OUT,SOURCES
from boot_range_check import Range
from command_check import Read
from model_bus_check import Result as Lookup
from monitor_constructor_input import ConstructorPhase,ROOT
from monitor_ap_input_check import exits


class Metadata(C.Structure):
    _fields_=[('range',Range),('lookup',Lookup),('node',U),('segments',I),('skipped',I)]


def compare(fn,ram,saved,table,withhold_last=False):
    image=saved['image']
    state=cold.Cold(stop=0x20894,table=table)
    state.log.dt,state.log.dt_length,state.log.dt_ready=ram.tree,ram.length,1
    assert ram.tree==saved['tree'] and ram.images['TXM-ro'][1]==image+cold.PAGE
    expect=saved['reads']
    reads=[]
    holes=[]
    @Read
    def read(_,pc,a,n,out):
        try:
            if ram.tree<=a<ram.tree+ram.length:
                off=a-ram.tree
                if withhold_last and off==expect[-1][1] and n==8: return 0
                reads.extend([pc,off+i,min(8,n-i)] for i in range(0,n,8))
                # This reader offers only ranges present in the recorded
                # guest projection. The model still selects every address.
                if any(i not in allowed for i in range(off,off+n)):
                    holes.append(('tree',pc,off,n))
                    return 0
            elif not image<=a<image+0x60000:
                holes.append(('unexpected',pc,n))
                return 0
            data=ram.read(a,n)
            if len(data)!=n: return 0
            C.memmove(out,data,n)
            return 1
        except Exception as e:
            holes.append((type(e).__name__,pc,n))
            return 0
    allowed={i for pc,a,n in expect for i in range(a,a+n)}
    result=Metadata()
    rc=fn(C.byref(state),image,read,None,C.byref(result))
    required=expect[:-1] if withhold_last else expect
    if holes or reads!=required:
        j=next((i for i,(a,b) in enumerate(zip(reads,required)) if a!=b),min(len(reads),len(required)))
        raise AssertionError((rc,hex(result.lookup.stop),holes[:2],j,reads[j:j+3],required[j:j+3]))
    if withhold_last:
        assert rc==1 and result.lookup.stop==expect[-1][0] and result.lookup.width==8
        assert result.lookup.missing==ram.tree+expect[-1][1] and not result.range.physical
        assert result.range.rounded==saved['calls'][1]
        return dict(stop=hex(result.lookup.stop),missing_width=result.lookup.width)
    assert rc==0 and hex(result.lookup.stop)==saved['stop'],(rc,hex(result.lookup.stop))
    assert bytes(result.range)[:48].hex()==saved['initial']
    assert [result.range.physical,result.range.rounded]==saved['calls'][:2]
    assert result.range.property_offset==expect[-1][1]
    return dict(stop=hex(result.lookup.stop),segments=result.segments,skipped=result.skipped,
                property_comparisons=result.lookup.properties,reads=len(reads),unique_bytes=len(allowed),
                highest_exclusive=max(allowed)+1,descriptor_bytes=result.range.bytes,
                rounded_bytes=result.range.rounded,initial_bytes=48,matched_read_order=True)


def main():
    results={}
    with tempfile.TemporaryDirectory() as tmp:
        cold.build(tmp,('command.c','model_bus.c'))
        fn=C.CDLL(str(Path(tmp)/'cold.so')).txm_startup_metadata_read
        fn.argtypes=[C.POINTER(cold.Cold),U,Read,C.c_void_p,C.POINTER(Metadata)]
        for name,root in SOURCES.items():
            case=load(root/'input.json.gz')
            saved=load(OUT/(name+'.json'))['target']
            with closing(LoaderBacking(case['plan'])) as reader:
                ram=ConstructorPhase(case,'C',reader) if root==ROOT else exits(case,'C',reader)
                _,backing=cold.allocation(ram,case,ram.used)
                item=compare(fn,ram,saved,backing+log.N)
                if name=='handoff': item['last_read_omitted']=compare(fn,ram,saved,backing+log.N,True)
            results[name]=item
            print(name,item,flush=True)
    write(OUT/'checks.json',dict(status='PASS_TXM_SPARSE_BOOT_METADATA',cases=results,
          scope='Only bytes touched by the original ADT lookup are available. No referenced payload reads.'))
    print('PASS_TXM_SPARSE_BOOT_METADATA')


if __name__=='__main__':
    main()
