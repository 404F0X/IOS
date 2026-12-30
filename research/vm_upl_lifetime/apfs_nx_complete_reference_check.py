"""Compare readable complete(0) C to four saved normal return projections.

The only model inputs are closed-{target,C}.json.gz. Expected stage objects,
call results and allocations are not admitted into the C state.
"""
import argparse
import ctypes as C
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from apfs_name_select_check import B, load, memory, save, value
from apfs_hash_setup_check import LIVE

HERE=Path(__file__).resolve().parent
BEGIN,COMMIT,DROP,GET_ID,RETURN=(B+x for x in
    (0x8661ae4,0x80fe5b0,0x80f96a8,0x8661f08,0xa160208))
GROUP_COUNT=B+0xab410e4
U=C.c_uint64
P=C.POINTER(C.c_uint8)


class Inputs(C.Structure):
    _fields_=[(n,U) for n in ('descriptor','mixed','data','upl','bitmap','page','object',
        'header_cache','bitmap_cache','header_bytes','mutex_count',
        'callback_status','transferred','direction')]


class Outputs(C.Structure):
    _fields_=[(n,U) for n in ('commit_upl','commit_offset','commit_size','commit_flags',
        'commit_page_list','commit_page_count','wire_count','page_busy','object_activity',
        'object_refs','bitmap','header_free_count','bitmap_free_count','mutex_count',
        'mixed_length','descriptor_flags','complete_return','callback_status','transferred')]


def read(m,a,n):return bytes(m[a+j] for j in range(n))
def array(m,a,n):return (C.c_uint8*n).from_buffer_copy(read(m,a,n))


def stock(m,pointer):
    table=value(m,B+0x79d3b18)
    index=value(m,table+((pointer>>14)&0xffffffff)*16,2)&0x3ff
    zone=B+0xab60f40+index*192
    size=value(m,zone+0x34,2);offset=value(m,zone+0x36,2)
    assert (pointer-(pointer&~0x3fff)-offset)%size==0
    return dict(index=index,zone=zone,size=size,offset=offset,cache=value(m,zone+0x40))


def assert_buffer(stage,address,actual,expected,excluded=()):
    target=read(expected,address,len(actual));raw=bytes(actual)
    mismatches=[(hex(j),a,b) for j,(a,b) in enumerate(zip(raw,target))
        if a!=b and not any(lo<=j<hi for lo,hi in excluded)]
    assert not mismatches,(stage,hex(address),mismatches[:12])


def check(lib,start_path,folder,actor):
    c=load(start_path);m=memory(c['blocks']);x=c['registers']
    assert c['entry']==BEGIN
    descriptor=x[0];mixed=value(m,descriptor+0x90);data=value(m,mixed+0x10)
    upl=value(m,data+56);bitmap=value(m,upl+0x88)
    object_addr=value(m,upl+0x38);page=value(m,object_addr+0x20)
    header_stock=stock(m,upl);bitmap_stock=stock(m,bitmap)
    assert header_stock['size']==192 and bitmap_stock['size']==16
    inputs=Inputs(descriptor=descriptor,mixed=mixed,data=data,upl=upl,bitmap=bitmap,
        page=page,object=object_addr,header_cache=header_stock['cache'],
        bitmap_cache=bitmap_stock['cache'],header_bytes=header_stock['size'],
        mutex_count=value(m,GROUP_COUNT,4),callback_status=x[20],transferred=x[21],direction=x[1])
    desc=array(m,descriptor,176);mi=array(m,mixed,40);da=array(m,data,136)
    up=array(m,upl,192);bits=array(m,bitmap,16)
    pg=array(m,page,48);obj=array(m,object_addr,256)
    hc=array(m,inputs.header_cache,192);bc=array(m,inputs.bitmap_cache,192)
    out=Outputs()
    assert lib.apfs_nx_complete_begin_reference(C.byref(inputs),desc,mi,da,up,C.byref(out))==0
    records={}
    for stage,pc in (('commit',COMMIT),('committed',DROP),('disposed',GET_ID),('returned',RETURN)):
        if stage=='committed':
            assert lib.apfs_nx_complete_commit_reference(C.byref(inputs),up,bits,pg,obj,C.byref(out))==0
        if stage=='disposed':
            assert lib.apfs_nx_complete_dispose_reference(C.byref(inputs),desc,mi,da,up,bits,
                hc,bc,C.byref(out))==0
        path=folder/f'{stage}-{actor}.json.gz';expected=load(path)
        assert expected['entry']==pc
        e=memory(expected['blocks']);y=expected['registers']
        buffers=[(descriptor,desc),(mixed,mi),(data,da),(upl,up),(bitmap,bits),(page,pg),(object_addr,obj)]
        if stage in ('disposed','returned'):
            buffers += [(inputs.header_cache,hc),(inputs.bitmap_cache,bc)]
            assert value(e,GROUP_COUNT,4)==out.mutex_count
        excluded=[]
        for address,buf in buffers:
            # getDescriptorID has an independent typed allocation after GET_ID.
            # Its newly published Reserved pointer is outside this model.
            omit=((0x10,0x18),) if stage=='returned' and address==descriptor else ()
            assert_buffer(stage,address,buf,e,omit)
            if omit:excluded.append(dict(address=hex(address+0x10),bytes=8,
                role='separate trace-ID Reserved allocation and pointer publication'))
        if stage=='commit':
            assert y[:6]==[out.commit_upl,out.commit_offset,out.commit_size,
                out.commit_flags,out.commit_page_list,out.commit_page_count]
        if stage=='committed':
            assert y[0]==upl and value(e,upl+0x10,4)==1
        if stage=='returned':
            assert y[0]==out.complete_return==0
            assert y[20]==out.callback_status and y[21]==out.transferred and y[23]==descriptor
        records[stage]=dict(expected=str(path),compared_bytes=sum(len(b) for _,b in buffers)-
            sum(r['bytes'] for r in excluded),excluded=excluded,
            wire_count=value(e,descriptor+0x88,4),page_busy=value(e,page+0x2c,4)&1,
            object_activity=value(e,object_addr+0x78,4),bitmap=value(e,bitmap),
            mixed_length=value(e,mixed+0x18))
    va=value(m,descriptor+0x78)
    assert read(m,va,4096)==read(e,va,4096)
    return dict(input=str(start_path),stages=records,descriptor=hex(descriptor),upl=hex(upl),
        page=hex(page),object=hex(object_addr),bitmap=hex(bitmap),
        callback_status=hex(out.callback_status),transferred=out.transferred,complete_return=out.complete_return,
        commit_arguments=[hex(out.commit_upl),out.commit_offset,out.commit_size,
            out.commit_flags,out.commit_page_list,out.commit_page_count],
        wire_count=[value(m,descriptor+0x88,4),out.wire_count],
        page_busy=[value(m,page+0x2c,4)&1,out.page_busy],
        object_activity=[value(m,object_addr+0x78,4),out.object_activity],object_refs=out.object_refs,
        bitmap_values=[value(m,bitmap),out.bitmap],mixed_length=[value(m,mixed+0x18),out.mixed_length],
        flags=[hex(value(m,descriptor+0x20,4)),hex(out.descriptor_flags)],
        returned_header_bytes=192,returned_bitmap_bytes=16,
        header_free_count=out.header_free_count,bitmap_free_count=out.bitmap_free_count,
        mutex_group_count=[inputs.mutex_count,out.mutex_count],
        header_stock={k:hex(v) if k in ('zone','cache') else v for k,v in header_stock.items()},
        bitmap_stock={k:hex(v) if k in ('zone','cache') else v for k,v in bitmap_stock.items()},
        stale_iopl_bytes_preserved_beyond_new_length=True,payload_preserved_bytes=4096,stop=hex(RETURN))


def run(args):
    reports={}
    with TemporaryDirectory(prefix='apfs-complete-reference-') as tmp:
        library=Path(tmp)/'reference.so'
        subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
            str(HERE/'apfs_nx_complete_reference.c'),'-o',str(library)],check=True)
        lib=C.CDLL(str(library))
        lib.apfs_nx_complete_begin_reference.argtypes=[C.POINTER(Inputs),P,P,P,P,C.POINTER(Outputs)]
        lib.apfs_nx_complete_commit_reference.argtypes=[C.POINTER(Inputs),P,P,P,P,C.POINTER(Outputs)]
        lib.apfs_nx_complete_dispose_reference.argtypes=[C.POINTER(Inputs),P,P,P,P,P,P,P,C.POINTER(Outputs)]
        for sample in ('vm','8g'):
            reports[sample]={a:check(lib,args.parent/sample/f'closed-{a}.json.gz',
                args.expected/sample,a) for a in ('target','C')}
            r=reports[sample]['target']
            print(sample,r['wire_count'],r['page_busy'],r['object_activity'],r['mixed_length'],flush=True)
    result=dict(status='PASS_APFS_NX_COMPLETE_REFERENCE',reports=reports,
        kind='hand-written portable complete(0), one external-list queue-state-2 resident page',
        entry=hex(BEGIN),stop=hex(RETURN),original_words_reexecuted=0,
        public_sources=['iokit/Kernel/IOMemoryDescriptor.cpp:4724-4851',
            'iokit/IOKit/IOMemoryDescriptor.h:261','osfmk/vm/vm_pageout.c:7729-7820,8170-8270,8750-8768',
            'osfmk/vm/vm_object.h:1215-1228'],
        model_inputs='closed input objects, page/UPL state, initial mutex count and finite allocator caches only',
        boundaries=['trace-ID Reserved allocation/publication after GET_ID; 8 descriptor bytes excluded only at returned',
            'VM diagnostics, allocator statistics and transient delayed-work allocation/free',
            'lock scheduling, other page states, faults, mapper/DMA, error-marked complete, multiple wires/pages',
            'later descriptor release, buffer completion and media/hardware activity'],
        comparison='four saved projections per actor; whole modeled objects/caches, scalar call and return values')
    args.output.mkdir(parents=True,exist_ok=True)
    save(args.output/'compact.json',result)
    print(result['status'],flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-media-write')
    p.add_argument('--expected',type=Path,default=LIVE/'apfs-nx-iopl-complete')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-complete-reference')
    run(p.parse_args())
