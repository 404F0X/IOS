"""Current AP copy/config into the ordinary VM prefix, public bytes by default."""
import ctypes as C
import json
from pathlib import Path
import tempfile

import monitor_boot_recipient_check as boot
import monitor_kernel_config_check as config
import monitor_image_catalog_check as catalog
from monitor_kernel_copy_check import ap,Physical
from monitor_ap_input_check import KERNEL

U,Y,Read=boot.U,boot.Y,boot.Read
HERE=Path(__file__).resolve().parent
OUT=(HERE.parents[1]/'../../sptm-boot-region-transition-live/monitor-vm-prefix').resolve()
UNITS=('monitor_vm_prefix',*boot.UNITS,'monitor_kernel_config','libsptm_initialize')
OFFSETS=(0x7a64ca0,0x7a93b30,0x79d90f0,0xab9bfb0,0x7a93b38,0xab8edf8,0xaba1328,
         0x7a65690,0x7a9aa38,0x7a64c90,0x79d90e8,0x79d90f8,0x79d9100,0x79d9108,
         0x7a64c70,0x7a64c78,0x79d9110)


class Result(C.Structure):
    _fields_=[('vm',ap.Result)]+[(name,U) for name in
        ('sp','boot_reads','config_reads','monitor_reads','private_reads','writes','written_bytes','missing','width')]+[
        ('globals',Y*136),('globals_written',Y*136),('stack',Y*0xc0),('stack_written',Y*0xc0),
        ('allow_software_tail',C.c_uint),('dependency',C.c_uint),('status',C.c_int)]


def bind(lib):
    fn=lib.vm_monitor_vm_prefix
    fn.argtypes=[C.POINTER(boot.Result),C.POINTER(Y),C.POINTER(Y),Read,C.c_void_p,
                 C.POINTER(U),U,C.c_uint,C.POINTER(Result)]
    fn.restype=C.c_int
    return fn


def add(blocks,address,data):blocks.append(dict(address=address,data=bytes(data).hex()))


def masked(blocks,address,data,mask):
    start=None
    for i,written in enumerate(bytes(mask)+b'\0'):
        if written and start is None:start=i
        if not written and start is not None:add(blocks,address+start,data[start:i]);start=None


def consume(lib,view,src,pub):
    physical=Read(('vm_monitor_published_read',lib))
    reader=type('PhysicalReader',(),{'read':lambda _,a,n:boot.read_physical(physical,view,a,n)})()
    options=type('Options',(),{'count_pa':src.count_pa,'rows_pa':src.rows_pa})()
    rows=Physical(reader,options)
    requests=[]
    @Read
    def virtual(_,a,out,n):
        try:
            data=rows.virtual(a,n);C.memmove(out,data,n);requests.append((a,n));return 1
        except Exception:return 0
    lib.vm_monitor_image_catalog.argtypes=[Read,C.c_void_p,U,C.POINTER(catalog.Catalog)]
    cat=catalog.Catalog();assert lib.vm_monitor_image_catalog(virtual,None,pub.address,C.byref(cat))==0
    copied=boot.Result();assert boot.bind(lib)(physical,view,src.count_pa,src.rows_pa,cat.images[0].header,
                                             pub.address,boot.SP,boot.FP,0xcc,C.byref(copied))==0
    local=Read(('vm_monitor_boot_recipient_read',lib));raw=(Y*144)();mask=(Y*144)()
    @ap.Write
    def store(_,pc,a,n,value):
        offset=a-(ap.B+0x7ad6468)
        if not 0<=offset<=144-n:return 0
        raw[offset:offset+n]=value.to_bytes(n,'little');mask[offset:offset+n]=b'\1'*n;return 1
    bus=ap.Bus(None,ap.Read(),ap.Read(),store,ap.Action());initialized=config.Result()
    initialize=lib.vm_monitor_kernel_config_local
    initialize.argtypes=[Read,C.c_void_p,U,C.POINTER(ap.Bus),C.POINTER(config.Result)]
    assert initialize(local,C.byref(copied),copied.copy.copy.value,C.byref(bus),C.byref(initialized))==0
    assert initialized.published
    x=(U*31)(*range(31));x[0]=0;x[1]=ap.BOOT_COPY;x[30]=ap.LAYOUT
    fn=bind(lib);k=ap.KC(KERNEL)
    code=ap.bind(k)[:2];report={}
    count_va=int.from_bytes(bytes(raw[8:16]),'little');rows_va=int.from_bytes(bytes(raw[16:24]),'little')
    for allow in (0,1):
        blocks=[]
        limit=0x480 if allow else 736
        masked(blocks,ap.BOOT_COPY,bytes(copied.boot[:limit]),bytes(copied.boot_written[:limit]))
        masked(blocks,ap.SPTM_COPY,bytes(copied.args),bytes(copied.args_written))
        for i,off in enumerate((0x7a65650,0x7ad54b0,0x79d8ff0,0x79d8948)):
            masked(blocks,ap.B+off,bytes(copied.globals[i*8:i*8+8]),bytes(copied.globals_written[i*8:i*8+8]))
        masked(blocks,ap.B+0x7ad6468,bytes(raw),bytes(mask))
        add(blocks,boot.SP-0xc0,b'\xcc'*0xc0)
        for off in OFFSETS:add(blocks,ap.B+off,b'\xcc'*8)
        add(blocks,count_va,rows.virtual(count_va,4))
        for i in range(len(rows.rows)):add(blocks,rows_va+i*24,rows.virtual(rows_va+i*24,20))
        c=dict(name='current-ap-vm-prefix',blocks=blocks,entry=ap.VM,registers=list(x),sp=boot.SP,
               initial_q=bytes(512).hex(),initial_nzcv=0x20000000,architecture={},profile=1,
               unicorn_cpu_model=3,return_sentinel=ap.LAYOUT,opaque_return_pac=True)
        target=ap.oracle.raw(c,*code);result=Result();requests.clear()
        status=fn(C.byref(copied),raw,mask,virtual,None,x,boot.SP,allow,C.byref(result))
        assert status==result.status==result.vm.status==target['status']
        assert result.vm.stop==target['stop']
        if not allow:
            assert (status,result.vm.stop,result.vm.missing,result.vm.width,result.dependency)==(
                1,ap.B+0x814ff3c,ap.BOOT_COPY+0x478,8,1)
            assert not requests
        else:
            assert status==0 and result.vm.stop==ap.LAYOUT and result.vm.reached_layout
            assert result.dependency==0
        cells=ap.memory(target['blocks'])
        assert bytes(result.globals)==b''.join(bytes(cells[ap.B+off+j] for j in range(8)) for off in OFFSETS)
        assert bytes(result.stack)==bytes(cells[boot.SP-0xc0+j] for j in range(0xc0))
        writes={a+j for op,_,a,n,_ in target['accesses'] if op=='w' for j in range(n)}
        assert bytes(result.globals_written)==bytes(int(ap.B+off+j in writes) for off in OFFSETS for j in range(8))
        assert bytes(result.stack_written)==bytes(int(boot.SP-0xc0+j in writes) for j in range(0xc0))
        beats=[(op,min(8,n-j)) for op,_,_,n,_ in target['accesses'] for j in range(0,n,8)]
        assert result.vm.reads==sum(op=='r' for op,n in beats)
        assert result.vm.writes==result.writes==sum(op=='w' for op,n in beats)
        assert result.written_bytes==sum(result.globals_written)+sum(result.stack_written)
        report['software_tail' if allow else 'public_only']=dict(status='PASS_LAYOUT' if allow else 'PASS_EXACT_PUBLIC_BOUNDARY',
            source_reads=result.boot_reads,config_reads=result.config_reads,monitor_reads=result.monitor_reads,
            private_reads=result.private_reads,writes=result.writes,unique_written_bytes=result.written_bytes,
            original_instructions=target['instructions'],all_private_bytes_equal=True,all_masks_equal=True,
            child_read_write_counts_equal=True,software_tail_explicit=bool(allow))
    bad=(Y*144).from_buffer_copy(bytes(mask));bad[0]=0;failed=Result()
    assert fn(C.byref(copied),raw,bad,virtual,None,x,boot.SP,1,C.byref(failed))==1
    assert failed.dependency==3 and failed.vm.stop==ap.B+0x8726c94
    report['config_mask_hole_rejected']=True
    return dict(status='PASS_MONITOR_VM_PREFIX',cases=report,current_ap_and_config=True,exit_results_loaded=False,
                publication_values_exported=False,scope='VM..LAYOUT software fields only')


def main():
    with tempfile.TemporaryDirectory(prefix='vm-prefix-') as temporary:
        lib=boot.publication.build(temporary,tuple('../vm_bootstrap/'+u+'.c' for u in UNITS if u!='monitor_regions'))
        previous=boot.consume;boot.consume=consume
        try:report=boot.current_view(lib)
        finally:boot.consume=previous
    report['compilation_units']=list(UNITS)
    OUT.mkdir(parents=True,exist_ok=True);(OUT/'compact.json').write_text(json.dumps(report,indent=2)+'\n')
    print(report['status'],flush=True)


if __name__=='__main__':main()
