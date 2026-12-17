"""Compare a physical-only C run with the independent raw TXM consumer."""
from contextlib import closing
import ctypes as C
from pathlib import Path
import struct
import tempfile

import cold_check as cold
from cold_check import U,Y,log,load,write,handoff,LoaderBacking
from model_check import projected_file,diagnostic
from monitor_ap_input_check import ROOT,exits
from monitor_start_check import MonitorRead,Run,Options,install


def physical_run(fn,template,dt,*,after=None):
    reader,options,_=install('exit','C')
    with closing(reader):
        # The same public fixture parameters as the procedure-based oracle.
        options.list=log.BOOT+0x800
        options.extra=0x6162636465666768
        assert template is None or len(template)<=dt['allocation']
        root=dt['base']
        end=root+dt['allocation']
        touched=[]
        errors=[]
        @MonitorRead
        def read(_,addr,out,width):
            try:
                if template is not None and addr<end and addr+width>root:
                    offset=addr-root
                    if offset<0 or offset+width>len(template): return 0
                    touched.append((offset,width))
                    data=template[offset:offset+width]
                else:
                    data=reader.read(addr,width)
                assert len(data)==width
                C.memmove(out,data,width)
                return 1
            except Exception as error:
                errors.append(type(error).__name__)
                return 0
        result=Run()
        # Unused bytes must stay at this original fill value.
        arena=(Y*0x14000).from_buffer_copy(b'\xa5'*0x14000)
        rc=fn(C.byref(options),read,None,arena,C.byref(arena,log.N),len(arena)-log.N,C.byref(result))
        assert not errors and rc==0 and result.stage==4,(errors,rc,result.stage,result.memory_status)
        if template is None:
            assert not result.model.found and result.model.identity==1
        else:
            assert result.model.found and result.model.identity==2
            assert touched and max(i+n for i,n in touched)==1008
        if after is not None:
            after(options,result,read)
            assert not errors
        return result,bytes(arena),touched


def main():
    case=load(ROOT/'exit/input.json.gz')
    raw,parsed=log.target(case['plan']['images']['TXM']['path'])
    template,markers=projected_file(case)
    dt,=[r for r in case['plan']['rows'] if r['name']=='DeviceTree']
    with tempfile.TemporaryDirectory() as tmp:
        start=cold.build(tmp,('boot_input.c','model.c','model_bus.c','monitor_start.c',
                              '../vm_bootstrap/monitor_regions.c'))
        lib=C.CDLL(str(Path(tmp)/'cold.so'))
        fn=lib.txm_monitor_start
        fn.argtypes=[C.POINTER(Options),MonitorRead,C.c_void_p,C.c_void_p,C.c_void_p,C.c_size_t,C.POINTER(Run)]
        result,expected,reads=physical_run(fn,template,dt)
        model=lib.txm_device_model
        model.argtypes=[C.POINTER(log.State),C.c_void_p,C.c_void_p,C.c_size_t,C.POINTER(Y)]
        compare=diagnostic(model)
        with closing(LoaderBacking(case['plan'])) as reader:
            ram=exits(case,'target',reader)
            def item(u,boot):
                # The original target receives the command pointer derived
                # independently from this actor's named image.
                struct.pack_into('<Q',boot,0x58,ram.boot_va+108)
                assert bytes(boot)==bytes(result.input)
            def consume(u,image,state,data,tree,*_):
                report=compare(u,image,state,data,tree)
                assert report['identity']==result.model.identity
                assert report['highest_exclusive']==max(i+n for i,n in reads)
                assert bytes(state)==bytes(result.cold)
                assert bytes(data)==expected
                assert bytes(u.mem_read(state.log.base,len(expected)))==expected
                assert bytes(u.mem_read(image+0x12500,0x90))==bytes(result.cold.config)
                return dict(identity=report['identity'],messages=len(report['logs']),
                            read_beats=report['reads'],stop=report['stop'])
            row,_=cold.run(start,case,ram,raw,parsed,entries=2049,tree_bytes=template,
                           shared=ram.shared,used_pages=ram.used,input_provider=item,
                           consumer=consume,page_calls=[])
        report=dict(status='PASS_PHYSICAL_TXM_FIRMWARE_MODEL',firmware_tree_bytes=len(template),
                    caller_tree_capacity=dt['allocation'],markers=markers,
                    native_boot_admission=False,source=str(ROOT),table_entries=result.cold.entries,
                    log_and_table_bytes=len(expected),input_bytes=len(result.input),
                    state_bytes=C.sizeof(result.cold),snapshot_reads=result.reads,diagnostic=row['consumer'],
                    boot_instructions=row['retired'],image_input_equal=True,working_memory_equal=True,
                    scope='Private firmware length projection on physical reads. Separate diagnostic ABI, '
                          'explicit caller parameters, external page requests only.')
        out=handoff.LIVE/'txm-physical-firmware'
        out.mkdir(exist_ok=True)
        write(out/'checks.json',report)
        print(report['status'],len(expected),report['state_bytes'],report['diagnostic'])


if __name__=='__main__':
    main()
