"""Check hand C UPL/page/prepare results against final saved APFS actors.

Uses the input page-array globals, including vm_first_phys_ppnum at K+AB81AF8.
Expected filled/released/prepared/dispatch states never become model inputs.
"""
import argparse
import ctypes as C
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from apfs_name_select_check import B, load, memory, save, value
from apfs_hash_setup_check import LIVE
from apfs_nx_dk_check import BUFFER

HERE=Path(__file__).resolve().parent
START,MEDIA=B+0x80fbe14,B+0xa158fa8
U=C.c_uint64
P=C.POINTER(C.c_uint8)


class Inputs(C.Structure):
    _fields_=[(n,U) for n in ('upl','page','vm_object','array_begin','array_end',
        'first_ppn','descriptor','mixed','data','disk_block','sector_bytes','request_flags')]


class Outputs(C.Structure):
    _fields_=[(n,U) for n in ('ppn','upl_flags','bitmap','object_refs_filled',
        'object_refs_released','object_activity','wire_count','descriptor_flags',
        'highest_page','mixed_length','transfer_offset','transfer_bytes',
        'media_descriptor','buffer_descriptor')]


def read(m,a,n):return bytes(m[a+j] for j in range(n))
def array(m,a,n):return (C.c_uint8*n).from_buffer_copy(read(m,a,n))


def identities(c,m,info):
    data=info-48
    mixed=[r['address'] for r in c['blocks'] if len(bytes.fromhex(r['data']))>=40
        and value(m,r['address']+0x10)==data]
    assert len(mixed)==1,mixed
    descriptor=[r['address'] for r in c['blocks'] if len(bytes.fromhex(r['data']))>=176
        and value(m,r['address']+0x90)==mixed[0]]
    assert len(descriptor)==1,descriptor
    return descriptor[0],mixed[0],data


def check(lib,start_path,expected_folder,actor):
    c=load(start_path);m=memory(c['blocks']);x=c['registers']
    assert c['entry']==START
    upl=x[25];object_addr=value(m,upl+0x38);page_addr=value(m,object_addr+0x20)
    info_addr=value(m,c['sp']+0x68);bitmap_addr=value(m,upl+0x88)
    descriptor,mixed_addr,data_addr=identities(c,m,info_addr)
    minor=value(m,value(m,value(m,B+0xadf6068)))
    inputs=Inputs(upl=upl,page=page_addr,vm_object=object_addr,
        array_begin=value(m,B+0x79d88e0),array_end=value(m,B+0xab81af0),
        first_ppn=value(m,B+0xab81af8,4),descriptor=descriptor,mixed=mixed_addr,
        data=data_addr,disk_block=value(m,BUFFER+0x78),sector_bytes=value(m,minor+32),
        request_flags=x[24])
    up=array(m,upl,144);bitmap=array(m,bitmap_addr,16)
    page=array(m,page_addr,48);object_bytes=array(m,object_addr,256)
    desc=array(m,descriptor,176);mixed=array(m,mixed_addr,40);data=array(m,data_addr,136)
    # The external slot is the first upl_page_info inside this same buffer.
    info=(C.c_uint8*8).from_buffer(data,48)
    caller_iopl=array(m,x[26],40)
    out=Outputs()
    assert lib.apfs_nx_iopl_fill_reference(C.byref(inputs),up,bitmap,info,page,
        object_bytes,C.byref(out))==0
    records={}
    for stage in ('filled','released','prepared'):
        if stage=='released':
            assert lib.apfs_nx_iopl_release_reference(object_bytes,C.byref(out))==0
        if stage=='prepared':
            assert lib.apfs_nx_iopl_finish_reference(C.byref(inputs),up,desc,mixed,
                data,caller_iopl,C.byref(out))==0
        path=expected_folder/f'{stage}-{actor}.json.gz';expected=load(path)
        e=memory(expected['blocks'])
        buffers=[(upl,up),(bitmap_addr,bitmap),(info_addr,info),
                 (page_addr,page),(object_addr,object_bytes)]
        if stage=='prepared':buffers += [(descriptor,desc),(mixed_addr,mixed),(data_addr,data)]
        for address,buf in buffers:
            actual=bytes(buf);target=read(e,address,len(buf))
            assert actual==target,(stage,hex(address),
                [(hex(j),a,b) for j,(a,b) in enumerate(zip(actual,target)) if a!=b][:8])
        records[stage]=dict(expected=str(path),compared_bytes=sum(len(b) for _,b in buffers),
            object_refs=value(e,object_addr+0x28,4),upl_flags=hex(value(e,upl+0x18,4)))
    final=load(expected_folder/f'{actor}.json.gz');e=memory(final['blocks']);y=final['registers']
    assert final['entry']==MEDIA
    assert y[0]==value(m,minor+16) and y[2:4]==[out.transfer_offset,out.media_descriptor]
    assert value(e,BUFFER+0xc0)==out.buffer_descriptor
    for address,buf in ((upl,up),(bitmap_addr,bitmap),(info_addr,info),(page_addr,page),
                        (object_addr,object_bytes),(descriptor,desc),(mixed_addr,mixed),(data_addr,data)):
        assert bytes(buf)==read(e,address,len(buf))
    va=value(m,descriptor+0x78)
    assert read(e,va,4096)==read(m,va,4096)
    return dict(input=str(start_path),stages=records,final=str(expected_folder/f'{actor}.json.gz'),
        descriptor=hex(descriptor),upl=hex(upl),page=hex(page_addr),
        physical_page_source=hex(B+0xab81af8),first_ppn=hex(inputs.first_ppn),
        computed_ppn=hex(out.ppn),upl_flags=hex(out.upl_flags),bitmap=out.bitmap,
        page_queue_state=(value(m,page_addr+0x24,4)>>16)&15,page_busy_after=value(e,page_addr+0x2c,4)&1,
        object_references=[out.object_refs_filled,out.object_refs_released],
        object_activity=out.object_activity,wire_count=out.wire_count,
        descriptor_flags=hex(out.descriptor_flags),highest_page=hex(out.highest_page),
        mixed_length=out.mixed_length,iopl_block_bytes=bytes(data[56:96]).hex(),
        transfer_offset=out.transfer_offset,transfer_bytes=out.transfer_bytes,
        descriptor_reference_count=value(e,descriptor+8,4),payload_preserved_bytes=4096,
        stop=hex(MEDIA))


def run(args):
    reports={}
    with TemporaryDirectory(prefix='apfs-iopl-reference-') as tmp:
        library=Path(tmp)/'reference.so'
        subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
            str(HERE/'apfs_nx_iopl_reference.c'),'-o',str(library)],check=True)
        lib=C.CDLL(str(library))
        lib.apfs_nx_iopl_fill_reference.argtypes=[C.POINTER(Inputs),P,P,P,P,P,C.POINTER(Outputs)]
        lib.apfs_nx_iopl_release_reference.argtypes=[P,C.POINTER(Outputs)]
        lib.apfs_nx_iopl_finish_reference.argtypes=[C.POINTER(Inputs),P,P,P,P,P,C.POINTER(Outputs)]
        for sample in ('vm','8g'):
            reports[sample]={a:check(lib,args.parent/sample/f'{a}.json.gz',
                args.expected/sample,a) for a in ('target','C')}
            r=reports[sample]['target']
            print(sample,r['computed_ppn'],r['upl_flags'],r['wire_count'],r['mixed_length'],flush=True)
    result=dict(status='PASS_APFS_NX_IOPL_REFERENCE',reports=reports,
        kind='hand-written portable one-page C; saved input objects and scalar globals',
        entry=hex(START),stop=hex(MEDIA),original_words_reexecuted=0,
        public_sources=['osfmk/vm/vm_page.h:170-171,426-432',
            'osfmk/vm/vm_pageout.c:9315-9332,9645-9650,9780-9796',
            'osfmk/vm/vm_pageout.h:454-461','osfmk/vm/vm_object.h:1205-1213',
            'iokit/Kernel/IOMemoryDescriptor.cpp:4330-4420,4694-4696'],
        inherited_inputs=['already allocated empty external-list UPL and its single-page bitmap',
            'single software resident page in queue state 2; first physical PPN read from input global',
            'four ioPLBlock padding bytes retained from input caller stack',
            'existing descriptor, metadata capacity and byte-aligned range'],
        boundaries=['page faults, physical translation, other page queue states and multi-page UPLs',
            'lock scheduling, transient work-context allocator/free and disposal/trace counters',
            'media implementation, hardware transfer and completion'],
        comparison='whole UPL/bitmap/page_info/page/vm_object at intermediate returns; descriptor/MixedData/buffer at prepared and media entry')
    args.output.mkdir(parents=True,exist_ok=True)
    save(args.output/'compact.json',result)
    print(result['status'],flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-iopl')
    p.add_argument('--expected',type=Path,default=LIVE/'apfs-nx-iopl-return')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-iopl-reference')
    run(p.parse_args())
