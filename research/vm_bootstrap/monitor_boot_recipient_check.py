"""Check only the private recipient against the established COPY composition.

Inputs are the current C constructor publication and its own catalog. The
compact report contains counts and comparisons, never carrier bytes.
"""
import ctypes as C
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'txm_log'))
import monitor_constructor_publication_check as producer
import monitor_publication_check as publication
import monitor_kernel_copy_check as copy
import monitor_image_catalog_check as catalog

U=C.c_uint64
Y=C.c_ubyte
Read=publication.MonitorRead
OUT=(HERE.parents[1]/'../../sptm-boot-region-transition-live/monitor-boot-recipient').resolve()
UNITS=('monitor_boot_recipient','monitor_kernel_copy','monitor_regions','arm_vm_handoff')
SP,FP=copy.ap.SP,0x1122334455667788


class Result(C.Structure):
    _fields_=[('copy',copy.Result)]+[(name,U) for name in
        ('sp','fp','reads','writes','written_bytes','missing','width')]+[
        ('boot',Y*0x480),('args',Y*0x188),('globals',Y*32),('stack',Y*16),
        ('boot_written',Y*0x480),('args_written',Y*0x188),('globals_written',Y*32),('stack_written',Y*16),
        ('status',C.c_int)]


def bind(lib):
    fn=lib.vm_monitor_boot_recipient
    fn.argtypes=[Read,C.c_void_p,U,U,U,U,U,U,Y,C.POINTER(Result)]
    fn.restype=C.c_int
    lib.vm_monitor_boot_recipient_read.argtypes=[C.c_void_p,U,C.c_void_p,C.c_size_t]
    lib.vm_monitor_boot_recipient_read.restype=C.c_int
    return fn


def consume(lib,view,src,pub):
    physical=Read(('vm_monitor_published_read',lib))
    # Catalog decoding reads this invocation's view, not a saved exit object.
    rows=copy.Physical(type('Reader',(),{'read':lambda _,a,n:read_physical(physical,view,a,n)})(),
                       type('Options',(),{'count_pa':src.count_pa,'rows_pa':src.rows_pa})())
    @Read
    def virtual(_,address,out,width):
        try:
            data=rows.virtual(address,width);C.memmove(out,data,width);return 1
        except Exception:return 0
    lib.vm_monitor_image_catalog.argtypes=[Read,C.c_void_p,U,C.POINTER(catalog.Catalog)]
    cat=catalog.Catalog()
    assert lib.vm_monitor_image_catalog(virtual,None,pub.address,C.byref(cat))==0
    header=cat.images[0].header
    fn=bind(lib);result=Result()
    assert fn(physical,view,src.count_pa,src.rows_pa,header,pub.address,SP,FP,0xcc,C.byref(result))==0
    assert result.copy.copy.stop==copy.ap.COPY_END and result.status==0
    expected={copy.ap.BOOT_COPY:bytearray(b'\xcc'*0x480),copy.ap.SPTM_COPY:bytearray(b'\xcc'*0x188),
              **{copy.ap.B+off:bytearray(b'\xcc'*8) for off in (0x7a65650,0x7ad54b0,0x79d8ff0,0x79d8948)},
              SP-16:bytearray(b'\xcc'*16)}
    masks={a:bytearray(len(data)) for a,data in expected.items()}
    def cell(a,n):
        for base,data in expected.items():
            if base<=a and a+n<=base+len(data):return base,data
        raise KeyError(a)
    @copy.ap.Read
    def read(_,pc,a,n,out):
        base,data=cell(a,n);out[0]=int.from_bytes(data[a-base:a-base+n],'little');return 1
    @copy.ap.Write
    def write(_,pc,a,n,value):
        base,data=cell(a,n);data[a-base:a-base+n]=value.to_bytes(n,'little');masks[base][a-base:a-base+n]=b'\1'*n;return 1
    @copy.ap.Action
    def action(*args):return 0
    bus=copy.Bus(None,read,read,write,action);prior=copy.Result()
    copy.bind(lib)(physical,view,src.count_pa,src.rows_pa,header-0x4000+0x58258,pub.address,
                   C.byref(bus),SP,FP,C.byref(prior))
    groups=[('boot',copy.ap.BOOT_COPY),('args',copy.ap.SPTM_COPY),
            ('globals',None),('stack',SP-16)]
    for name,address in groups:
        addresses=[copy.ap.B+off for off in (0x7a65650,0x7ad54b0,0x79d8ff0,0x79d8948)] if address is None else [address]
        assert bytes(getattr(result,name))==b''.join(expected[a] for a in addresses)
        assert bytes(getattr(result,name+'_written'))==b''.join(masks[a] for a in addresses)
    assert bytes(result.copy)==bytes(prior)
    assert result.reads==prior.recipient_reads and result.writes==prior.recipient_writes
    assert result.written_bytes==0x480+0x188+32+16
    assert bytes(result.stack)==FP.to_bytes(8,'little')+(copy.ap.B+0x814f710).to_bytes(8,'little')
    destination=(Y*0x608)()
    assert lib.vm_monitor_boot_recipient_read(C.byref(result),copy.ap.BOOT_COPY,destination,len(destination))
    assert bytes(destination)==bytes(result.boot)+bytes(result.args)
    # A private second invocation cannot reuse the first receiver's storage.
    preserved=bytes(result);second=Result()
    assert fn(physical,view,src.count_pa,src.rows_pa,header,pub.address,SP,FP,0x5a,C.byref(second))==0
    assert bytes(result)==preserved and bytes(second.boot)==bytes(result.boot)
    @Read
    def hole(context,address,out,width):
        if address==rows.locate(header-0x4000+0x58258,8):return 0
        return physical(view,address,out,width)
    failed=Result()
    assert fn(hole,None,src.count_pa,src.rows_pa,header,pub.address,SP,FP,0xa5,C.byref(failed))==1
    assert failed.copy.copy.status==1 and not any(failed.boot_written)
    assert bytes(failed.boot)==b'\xa5'*len(failed.boot) and all(failed.stack_written)
    uncovered=(Y*8).from_buffer_copy(b'\x5a'*8)
    assert not lib.vm_monitor_boot_recipient_read(C.byref(failed),copy.ap.BOOT_COPY,uncovered,8)
    assert bytes(uncovered)==b'\x5a'*8 and (failed.missing,failed.width)==(copy.ap.BOOT_COPY,1)
    return dict(status='PASS_MONITOR_BOOT_RECIPIENT',source_from_current_catalog=True,
                args_from_current_publication=True,exit_results_loaded=False,
                source_reads=prior.reads,source_bytes=prior.bytes,recipient_reads=result.reads,
                recipient_writes=result.writes,unique_written_bytes=result.written_bytes,
                boot_bytes=len(result.boot),args_bytes=len(result.args),globals_bytes=32,stack_bytes=16,
                all_private_bytes_equal=True,all_write_masks_equal=True,stack_saves_equal=True,
                repeated_invocation_isolated=True,physical_hole_retains_fill=True,
                uncovered_recipient_read_rejected=True,failed_read_preserves_output=True,
                contiguous_recipient_read_equal=True)


def read_physical(fn,context,address,width):
    data=(Y*width)()
    if not fn(context,address,data,width):raise KeyError(address)
    return bytes(data)


def current_view(lib):
    # Produce one current view from its retained constructor input ABI.
    root=producer.HANDOFF/'constructor';case=producer.load(root/'input.json.gz')
    saved=producer.load(root/'C-v1/input-state.json.gz');base=producer.body.f.base(case)
    domain=producer.body.stacks.restore(case,saved,producer.body.START)
    view=publication.P();errors=[]
    try:
        @Read
        def physical(_,a,out,n):
            try:
                data=domain.main_reader.read(a,n);C.memmove(out,data,n);return int(len(data)==n)
            except Exception:return 0
        bank=producer.body.Reads(saved)
        action=producer.caller.observed_actions(domain,[],errors,bank.read)
        anchors=[producer.body.stacks.live.translate(domain,base+off)[0] for off in (0xa5a58,0xa5a60)]
        src=publication.Source(base,*anchors,physical,action,publication.Observe(),None)
        initial=producer.body.stacks.live.regions.state_from(saved['final_state'],producer.caller.State)
        prefix,pub=producer.Prefix(),publication.Publication()
        fn=lib.vm_monitor_publish_constructor
        fn.argtypes=[C.POINTER(publication.Source),C.POINTER(producer.caller.State),C.POINTER(producer.Prefix),
                     C.POINTER(publication.Publication),C.POINTER(publication.P)]
        assert fn(C.byref(src),C.byref(initial),C.byref(prefix),C.byref(pub),C.byref(view))==0 and view.value
        assert not errors
        return consume(lib,view,src,pub)
    finally:
        lib.vm_monitor_publication_release(view);domain.main_reader.close()


def main():
    with tempfile.TemporaryDirectory(prefix='boot-recipient-') as tmp:
        lib=publication.build(tmp,tuple('../vm_bootstrap/'+unit+'.c' for unit in UNITS if unit!='monitor_regions'))
        report=current_view(lib)
    report['compilation_units']=list(UNITS)
    OUT.mkdir(parents=True,exist_ok=True)
    (OUT/'compact.json').write_text(json.dumps(report,indent=2)+'\n')
    print(report['status'],report['unique_written_bytes'],flush=True)


if __name__=='__main__':main()
