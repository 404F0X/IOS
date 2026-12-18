"""Length-only ordinary diagnostic on one live private SPTM publication.

The retained independent command_check receipt supplies original instruction
evidence. No command contents or command bytes are returned or recorded here.
"""
import ctypes as C
import json
from pathlib import Path
import struct
import tempfile

from cold_check import U,I,Y,log,load,handoff
from command_check import Result as Command
from monitor_start_check import Options,Run,MonitorRead
from monitor_publication_check import build,Source,Observe,Publication,caller,P
from monitor_constructor_publication_check import Prefix


class Result(C.Structure):
    _fields_=[('publication',Command),('length',Command)]+[
        (k,U) for k in ('image','pointer','reads','bytes','missing','width')]+[
        ('stage',I),('memory_status',I),('component_status',C.c_int32)]


def bind(lib):
    fn=lib.txm_monitor_command
    fn.argtypes=[C.POINTER(Options),C.POINTER(Run),MonitorRead,P,C.POINTER(Result)]
    fn.restype=C.c_int
    return fn


def consume(lib,options,run,physical,context=None):
    result=Result()
    rc=bind(lib)(C.byref(options),C.byref(run),physical,context,C.byref(result))
    assert rc==result.component_status
    return result


def inspect(lib,name,receipt):
    from monitor_session import open_input
    case,saved,offset,domain,register_read=open_input(name)
    base=case['barrier_image_base']
    entry=caller.cpu.prior.regions.state_from(saved['final_state'],caller.State)
    view=P()
    events,errors=[],[]
    try:
        @MonitorRead
        def physical(_,address,out,width):
            try:
                data=domain.main_reader.read(address,width)
                if len(data)!=width:return 0
                C.memmove(out,data,width)
                return 1
            except Exception as exc:
                errors.append((type(exc).__name__,width))
                return 0
        action=caller.observed_actions(domain,events,errors,register_read)
        anchors=[caller.cpu.prior.translate(domain,base+off)[0] for off in (0xa5a58,0xa5a60)]
        source=Source(base,*anchors,physical,action,Observe(),None)
        pub=Publication()
        if offset==0x75d50:
            prefix=Prefix()
            fn=lib.vm_monitor_publish_constructor
            fn.argtypes=[C.POINTER(Source),C.POINTER(caller.State),C.POINTER(Prefix),
                         C.POINTER(Publication),C.POINTER(P)]
            rc=fn(C.byref(source),C.byref(entry),C.byref(prefix),C.byref(pub),C.byref(view))
        else:
            rc=lib.vm_monitor_publish(C.byref(source),C.byref(entry),C.byref(pub),C.byref(view))
        assert rc==0 and view.value and not errors
        read=MonitorRead(('vm_monitor_published_read',lib))
        options=Options(base,pub.address,*anchors,0,0,0,0,2049)
        run=Run()
        space=(Y*0x14000)()
        start=lib.txm_monitor_start
        start.argtypes=[C.POINTER(Options),MonitorRead,P,P,P,C.c_size_t,C.POINTER(Run)]
        assert start(C.byref(options),read,view,space,C.byref(space,log.N),0xc000,C.byref(run))==0
        assert not errors and run.stage==4
        before=bytes(run)

        # Only region/inventory metadata is read in Python. Command vectors
        # flow from the physical callback straight to the private C reader.
        def physical_metadata(address,width):
            out=(Y*width)()
            assert read(view,address,out,width)
            return bytes(out)
        count,=struct.unpack('<I',physical_metadata(anchors[0],4))
        regions=[struct.unpack('<QQI',physical_metadata(anchors[1]+i*24,20)) for i in range(count)]
        def locate(address,width):
            pa,=[p+address-v for p,v,n in regions if v and v<=address and address+width<=v+n*0x4000]
            return pa
        def metadata(address,width):return physical_metadata(locate(address,width),width)
        images,=struct.unpack('<I',metadata(base+0xa5410,4))
        named=[]
        for i in range(images):
            row=metadata(base+0xa5418+i*40,40)
            name_address,=struct.unpack_from('<Q',row)
            if metadata(name_address,40).split(b'\0',1)[0]==b'BootArgs':
                named.append(struct.unpack_from('<QQI',row,16))
        (named_pa,named_va,named_pages),=named
        pointer=run.cold.log.bootargs
        assert pointer==struct.unpack_from('<Q',bytes(run.input),0x58)[0]==named_va+108
        assert locate(pointer,1)==named_pa+108
        xnu_source=run.inventory.catalog.images[0].header-0x4000+0x58258
        xnu_pa=locate(xnu_source,1)
        assert xnu_source!=named_va and xnu_pa!=named_pa
        if pub.exit.known_mask&2:assert pub.exit.x[1]==xnu_source
        image=run.inventory.catalog.images[1].header-0x4000
        slot_pa=locate(image+0x10670,8)
        slot_before=physical_metadata(slot_pa,8)
        assert slot_before==bytes(8)

        attempts=[]
        withheld=None
        @MonitorRead
        def observed(_,address,out,width):
            attempts.append((address,width))
            if withheld is not None and address<withheld+16 and withheld<address+width:
                return 0
            return read(view,address,out,width)
        full=consume(lib,options,run,observed)
        complete_attempts=list(attempts)
        assert full.component_status==full.memory_status==0 and full.stage==4
        assert full.publication.published and full.publication.stop==0x18460
        assert full.publication.address==full.length.address==full.pointer==pointer
        assert full.length.stop==0x184ac and full.length.length==receipt['command_length']
        assert full.length.vectors==receipt['vectors']
        assert full.length.length==run.inventory.command_length
        assert physical_metadata(slot_pa,8)==slot_before and bytes(run)==before
        first=pointer&-16
        assert first-named_va==receipt['first_relative_read']
        assert first-named_va+16*full.length.vectors==receipt['end_relative_read']
        holes={}
        for label,va,pc,vectors in (
            ('first_vector',first,0x23a08,0),
            ('next_vector',first+16,0x23a30,1)):
            withheld=locate(va,16)
            attempts.clear()
            short=consume(lib,options,run,observed)
            assert short.component_status==short.memory_status==1 and short.stage==3
            assert short.length.stop==pc and short.length.missing==va and short.length.width==16
            assert short.missing==withheld and short.width==16
            assert short.length.vectors==vectors and short.length.length==0
            assert attempts[-1]==(withheld,16)
            assert attempts==complete_attempts[:len(attempts)]
            holes[label]=dict(status=short.component_status,stop=hex(pc),width=16,
                              vectors=short.length.vectors,length=short.length.length,
                              virtual=hex(va),physical=hex(withheld),stopped_at_first_gap=True)
        assert not errors and bytes(run)==before and physical_metadata(slot_pa,8)==slot_before
        return dict(status=full.component_status,stop=hex(full.length.stop),
                    length=full.length.length,vectors=full.length.vectors,
                    physical_reads=len(complete_attempts),region_reads=full.reads,read_bytes=full.bytes,
                    pointer=hex(pointer),private_publication=True,source_unchanged=True,
                    provenance=dict(txm='This publication named BootArgs image VA + 108, via boot_input.c',
                                    named_bootargs_va=hex(named_va),named_bootargs_pa=hex(named_pa),
                                    named_bootargs_pages=named_pages,
                                    xnu='This publication SPTM-ro header - 0x4000 + 0x58258',
                                    xnu_boot_source=hex(xnu_source),xnu_boot_pa=hex(xnu_pa),
                                    distinct_sources=True),holes=holes)
    finally:
        lib.vm_monitor_publication_release(view)
        domain.main_reader.close()


def main():
    receipt=load(handoff.LIVE/'txm-command/checks.json')
    assert receipt['status']=='PASS_TXM_COMMAND_PROJECTION'
    original=receipt['actors']['target']['r2_named']
    assert original==receipt['actors']['C']['r2_named']
    assert C.sizeof(Result)==144
    with tempfile.TemporaryDirectory(prefix='monitor-command-') as tmp:
        lib=build(tmp,('monitor_command.c',))
        cases={name:inspect(lib,name,original) for name in ('caller','constructor','handoff')}
    out=handoff.LIVE/'monitor-command/compact.json'
    out.parent.mkdir(exist_ok=True)
    report=dict(status='PASS_TXM_MONITOR_COMMAND',cases=cases,
                independent_original_evidence='txm-command/checks.json',
                original_publish_instructions=original['published_instructions'],
                original_reader_instructions=original['reader_instructions'],
                diagnostic_abi='Separate command publish and length entries; private slot only',
                command_contents_recorded=False,missing_bytes_inferred=False,
                result_bytes=C.sizeof(Result),native_boot_admission=False)
    out.write_text(json.dumps(report,indent=2)+'\n')
    print('PASS_TXM_MONITOR_COMMAND',','.join(f'{k}:{v["length"]}/{v["vectors"]}vectors' for k,v in cases.items()))


if __name__=='__main__':main()
