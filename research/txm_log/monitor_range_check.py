"""Cross-source descriptions only: reuse saved metadata outputs, never payloads."""
import ctypes as C
import gzip
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
VM=HERE.parent/'vm_bootstrap'
sys.path.insert(0,str(VM))
from sptm_loader_backing import LoaderBacking

Q=HERE.parents[3]
LIVE=Q/'sptm-boot-region-transition-live'
U=C.c_uint64
Read=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,C.c_size_t)


class Range(C.Structure):
    _fields_=[('initial',U*5)]+[(k,U) for k in ('backing','physical','bytes','rounded','property_offset')]


class Options(C.Structure):
    _fields_=[(k,U) for k in ('monitor','count_pa','rows_pa')]


class Result(C.Structure):
    _fields_=[(k,U) for k in (
        'physical bytes rounded pages end rounded_end catalog_count examined start_matches exact_matches '
        'covering_matches overlap_matches name_matches image_index image_pa image_va image_pages image_bytes '
        'image_end image_va_end offset_in_image bytes_remaining rounded_remaining region_count region_matches '
        'region_index region_pa region_va region_bytes region_end range_va range_va_end translated_pa reads '
        'read_bytes missing width').split()]+[(k,C.c_uint32) for k in (
        'stage','memory_status','status','missing_is_physical')]+[('name',C.c_char*40)]


def bind(lib):
    fn=lib.txm_monitor_range
    fn.argtypes=[C.POINTER(Range),Read,C.c_void_p,C.POINTER(Options),C.POINTER(Result)]
    fn.restype=C.c_int
    return fn


def consume(lib,descriptor,physical,context,options):
    """Accepts an existing metadata.range ctypes object and live physical view."""
    result=Result()
    pointer=C.cast(C.byref(descriptor),C.POINTER(Range))
    rc=bind(lib)(pointer,physical,context,C.byref(options),C.byref(result))
    assert rc==result.status
    return result


def load(path):
    path=Path(path)
    if path.suffix=='.gz':
        with gzip.open(path,'rt') as stream:return json.load(stream)
    return json.loads(path.read_text())


def install(name):
    if name=='constructor':
        root=Q/'sptm-boot-args-state/new-source-abi'
        record=load(root/'C-v1/C.json.gz')
    elif name=='handoff':
        root=Q/'sptm-boot-entry-targets/new-source-abi/positive/handoff/exit'
        record=load(root.parent/'constructor/C-v1/C.json.gz')
    else:raise ValueError(name)
    case=load(root/'input.json.gz');saved=load(root/'C-v1/C.json.gz')
    base=case['barrier_image_base']
    def anchor(off):
        value,={row['PA'] for row in record['translated_accesses'] if row['mode']=='r' and row['VA']==base+off}
        return value
    backing=LoaderBacking(case['plan'])
    for row in saved['overlays']:backing.write(row['address'],bytes.fromhex(row['data']))
    return backing,Options(base,anchor(0xa5a58),anchor(0xa5a60))


def independent(backing,options,descriptor):
    """Whitelist precisely the permitted table/directory/name reads."""
    allowed=set()
    def physical(address,width):
        allowed.add((address,width))
        return backing.read(address,width)
    count,=struct.unpack('<I',physical(options.count_pa,4))
    regions=[struct.unpack('<QQI',physical(options.rows_pa+i*24,20)) for i in range(count)]
    def read(address,width):
        pa,=[pa+address-va for pa,va,pages in regions if va and va<=address and address+width<=va+pages*0x4000]
        return physical(pa,width)
    count,=struct.unpack('<I',read(options.monitor+0xa5410,4))
    images=[]
    for i in range(count):
        raw=read(options.monitor+0xa5418+i*40,40)
        name=read(struct.unpack_from('<Q',raw)[0],40).split(b'\0',1)[0].decode('ascii')
        pa,va,pages=struct.unpack_from('<QQI',raw,16)
        images.append((name,pa,va,pages))
    candidates=[(i,row) for i,row in enumerate(images)
                if row[1]<=descriptor.physical and descriptor.physical+descriptor.rounded<=row[1]+row[3]*0x4000]
    assert len(candidates)==1
    index,(name,pa,va,pages)=candidates[0]
    region,=[i for i,(p,v,n) in enumerate(regions) if p<=descriptor.physical and descriptor.physical+descriptor.rounded<=p+n*0x4000]
    return dict(index=index,name=name,pa=pa,va=va,pages=pages,region=region,count=count),allowed


def inspect(lib,name,metadata_receipt):
    # The retained C comparison checked both descriptor words against these
    # original outputs. Only the three public range output scalars are inputs;
    # unused txm_boot_range members are not read by the new C entry.
    target=load(LIVE/'txm-startup-metadata'/f'{name}.json')['target']
    saved=metadata_receipt['cases'][name]
    descriptor=Range(physical=target['calls'][0],bytes=saved['descriptor_bytes'],rounded=saved['rounded_bytes'])
    assert descriptor.rounded==target['calls'][1] and saved['stop']==target['stop']=='0x1cf9c'
    backing,options=install(name)
    try:
        expected,allowed=independent(backing,options,descriptor)
        reads=[];unexpected=[];withheld=None
        @Read
        def physical(_,address,out,width):
            if (address,width) not in allowed:
                unexpected.append((address,width));return 0
            if withheld is not None and address==withheld:
                return 0
            try:
                raw=backing.read(address,width)
                if len(raw)!=width:return 0
                C.memmove(out,raw,width);reads.append((address,width));return 1
            except Exception:return 0
        result=consume(lib,descriptor,physical,None,options)
        assert result.status==result.memory_status==0 and not unexpected,(result.status,result.stage,result.memory_status)
        assert (result.image_index,result.name.decode(),result.image_pa,result.image_va,result.image_pages,result.region_index)==(
            expected['index'],expected['name'],expected['pa'],expected['va'],expected['pages'],expected['region'])
        assert result.start_matches==result.exact_matches==result.covering_matches==result.name_matches==result.region_matches==1
        assert result.pages==result.image_pages==4 and result.rounded==result.image_bytes==65536
        assert result.offset_in_image==result.bytes_remaining==result.rounded_remaining==0
        assert result.translated_pa==descriptor.physical
        assert all(not (a<descriptor.physical+descriptor.rounded and descriptor.physical<a+n) for a,n in reads)
        row={key:getattr(result,key) for key in (
            'status','stage','pages','bytes','rounded','catalog_count','examined','start_matches','exact_matches',
            'covering_matches','overlap_matches','name_matches','image_index','image_pages','image_bytes',
            'offset_in_image','bytes_remaining','rounded_remaining','region_count','region_matches','region_index','reads','read_bytes')}
        row.update(name=result.name.decode(),physical=hex(result.physical),end=hex(result.end),rounded_end=hex(result.rounded_end),
                   image_pa=hex(result.image_pa),image_end=hex(result.image_end),image_va=hex(result.image_va),
                   range_va_end=hex(result.range_va_end),region_end=hex(result.region_end),
                   independent_description_equal=True,physical_reads=len(reads),payload_reads=0,unexpected_reads=len(unexpected))
        # One new withheld-directory input: preserve its actual physical4B read.
        withheld=next(a for a,n in allowed if n==4 and a!=options.count_pa)
        hole=consume(lib,descriptor,physical,None,options)
        assert (hole.status,hole.memory_status,hole.missing,hole.width,hole.missing_is_physical)==(1,1,withheld,4,1)
        row['missing_directory_count']=dict(status=hole.status,stage=hole.stage,physical=hex(hole.missing),width=hole.width)
        return row
    finally:backing.close()


def main():
    receipt=load(LIVE/'txm-startup-metadata/checks.json')
    with tempfile.TemporaryDirectory(prefix='monitor-range-') as tmp:
        library=Path(tmp)/'range.so'
        subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
                        str(HERE/'monitor_range.c'),str(VM/'monitor_regions.c'),'-o',str(library)],check=True)
        lib=C.CDLL(str(library))
        cases={name:inspect(lib,name,receipt) for name in ('constructor','handoff')}
    out=LIVE/'monitor-range/compact.json';out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(dict(status='PASS_TXM_MONITOR_RANGE',cases=cases,
        metadata_source='Retained txm_startup_metadata_read comparison and target ordinary range outputs',
        physical_source='Each phase retained C actor publication',
        historical_flows_executed=0,module_contents_read=False,
        compile_units=['research/txm_log/monitor_range.c','research/vm_bootstrap/monitor_regions.c'],
        dependencies=['Python standard library','GCC','sptm_loader_backing.py','retained local inputs']),indent=2)+'\n')
    print('PASS_TXM_MONITOR_RANGE',','.join(f'{name}:{row["name"]}/{row["pages"]}pages' for name,row in cases.items()))


if __name__=='__main__':main()
