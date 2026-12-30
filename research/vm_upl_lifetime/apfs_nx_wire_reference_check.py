"""Compare hand C wireVirtual state/UPL arguments to saved normal execution.

The C side uses only the completed descriptor and its existing metadata as
inputs. The saved UPL entry supplies expected outputs; X7 is reported only.
"""
import argparse
import ctypes as C
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from apfs_name_select_check import B, load, memory, save, value
from apfs_hash_setup_check import LIVE

HERE=Path(__file__).resolve().parent
ENTRY,END=B+0xa15cef4,B+0x80fb0a4
U=C.c_uint64


class Inputs(C.Structure):
    _fields_=[(n,U) for n in ('descriptor','mixed','data','task','kernel_task',
        'map','kernel_map','map_page_shift','for_direction')]


class Outputs(C.Structure):
    _fields_=[(n,U) for n in ('direction','physical_span','appended_bytes',
        'entries_length','page_offset','mapped_page','dma_access','wire_count',
        'call_map','call_start','indirect_size','page_info','indirect_page_count',
        'indirect_flags','pending_pc')]


def read(m,a,n):
    return bytes(m[a+j] for j in range(n))


def check(fn,start_path,end_path):
    start,end=load(start_path),load(end_path)
    assert start['entry']==ENTRY and end['entry']==END
    m,e=memory(start['blocks']),memory(end['blocks'])
    obj=start['registers'][0]
    mixed=value(m,obj+0x90);data=value(m,mixed+0x10)
    task=value(m,obj+0x70);vm_map=value(m,task+0x28)
    inputs=Inputs(descriptor=obj,mixed=mixed,data=data,task=task,
        kernel_task=value(m,B+0x7ad2790),map=vm_map,
        kernel_map=value(m,B+0x7ad2798),map_page_shift=value(m,vm_map+0x34,2),
        for_direction=0) # actual APFS caller A15CFCC: mov w1,#0
    object_bytes=(C.c_uint8*176).from_buffer_copy(read(m,obj,176))
    mixed_bytes=(C.c_uint8*40).from_buffer_copy(read(m,mixed,40))
    data_bytes=(C.c_uint8*136).from_buffer_copy(read(m,data,136))
    out=Outputs()
    assert fn(C.byref(inputs),object_bytes,mixed_bytes,data_bytes,C.byref(out))==0
    assert bytes(object_bytes)==read(e,obj,176)
    assert bytes(mixed_bytes)==read(e,mixed,40)
    assert bytes(data_bytes)==read(e,data,136)
    x=end['registers']
    actual=dict(map=x[0],start=x[1],size=value(e,x[2],4),page_info=x[4],
        page_count=value(e,x[5],4),flags=value(e,x[6],4))
    expected=dict(map=out.call_map,start=out.call_start,size=out.indirect_size,
        page_info=out.page_info,page_count=out.indirect_page_count,flags=out.indirect_flags)
    assert actual==expected,(actual,expected)
    assert value(e,data+0x2d,1)>>6==out.dma_access==1
    assert value(e,mixed+0x18)==out.entries_length==56
    assert value(e,obj+0x88,4)==out.wire_count==0
    assert out.pending_pc==END
    assert read(m,out.call_start,4096)==read(e,out.call_start,4096)
    return dict(input=str(start_path),expected=str(end_path),descriptor=hex(obj),
        mixed=hex(mixed),data=hex(data),task=hex(task),map=hex(vm_map),
        direction=out.direction,rounded_physical_span=out.physical_span,
        x1=hex(actual['start']),indirect_x2=actual['size'],x4=hex(actual['page_info']),
        indirect_x5=actual['page_count'],indirect_x6=hex(actual['flags']),
        x7_tag_observed_only=hex(x[7]),fDMAAccess=out.dma_access,
        entries_length_before=value(m,mixed+0x18),entries_length=out.entries_length,
        appended_bytes=out.appended_bytes,wire_count=out.wire_count,
        compared_bytes=dict(descriptor=176,mixed=40,data=136),payload_preserved_bytes=4096,
        stop=hex(END))


def run(args):
    reports={}
    with TemporaryDirectory(prefix='apfs-wire-reference-') as tmp:
        library=Path(tmp)/'reference.so'
        subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror',
            '-shared','-fPIC',str(HERE/'apfs_nx_wire_reference.c'),'-o',str(library)],check=True)
        fn=C.CDLL(str(library)).apfs_nx_wire_reference
        fn.argtypes=[C.POINTER(Inputs),*[C.POINTER(C.c_uint8)]*3,C.POINTER(Outputs)]
        fn.restype=C.c_int
        for sample in ('vm','8g'):
            reports[sample]={actor:check(fn,args.parent/sample/f'built-{actor}.json.gz',
                args.expected/sample/f'{actor}.json.gz') for actor in ('target','C')}
            r=reports[sample]['target']
            print(sample,r['indirect_x2'],r['indirect_x5'],r['indirect_x6'],
                r['entries_length'],r['wire_count'],flush=True)
    result=dict(status='PASS_APFS_NX_WIRE_REFERENCE',reports=reports,
        kind='hand-written portable C; normal single-range Out preparation',
        entry=hex(ENTRY),stop=hex(END),original_words_reexecuted=0,
        public_sources=['iokit/Kernel/IOMemoryDescriptor.cpp:4083-4316,4665-4695,6220-6258',
            'iokit/IOKit/IOMemoryDescriptor.h:63,197-198',
            'osfmk/mach/memory_object_types.h:475,526,536,538'],
        target_evidence=['A15CFCC direction argument zero; descriptor supplies Out=2',
            '8662200..8662234 DMA-access bits, mapped-base reset and UPL flags',
            '86622A4..86622CC page-info size and MixedData length calculation'],
        inherited_inputs=['completed descriptor, MixedData object/buffer and current capacities',
            'existing conditional task-map publication, 16-KiB map and zeroed unused page-info storage',
            'dynamic factory input uses explicit software VA from the archived arm-vm-layout first row and the copied 4096-byte original payload'],
        boundaries=['ordinary dynamic-backing branch selected; kernel-static UPL path excluded',
            'memRef, mapper, multiple ranges, alternate directions and preparation modifiers',
            'existing wires, metadata growth, locking and trace services',
            'X7 tag generation and UPL execution/return; wire count increments after successful wireVirtual'],
        comparison='whole descriptor/MixedData/buffer plus X0/X1/X4 and pointed-to X2/X5/X6 values')
    args.output.mkdir(parents=True,exist_ok=True)
    save(args.output/'compact.json',result)
    print(result['status'],flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-wire-layout')
    p.add_argument('--expected',type=Path,default=LIVE/'apfs-nx-wire-layout')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-wire-reference')
    run(p.parse_args())
