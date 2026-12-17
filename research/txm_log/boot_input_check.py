"""Cross-check the loader adapter using the two saved SPTM constructor images."""
from contextlib import closing
import ctypes as C
from pathlib import Path
import struct
import tempfile

import cold_check as cold
from cold_check import U, Y, PAGE, arm, uc, handoff, log, load, write, LoaderBacking
from monitor_constructor_input import ROOT, ConstructorPhase
from monitor_image_catalog_check import Catalog, Read as MonitorRead, image_dict
from model_check import diagnostic


class MonitorReport(C.Structure):
    _fields_=[('catalog',Catalog)]+[(name,U) for name in (
        'count','selected','resolved','used_pages','command_length','failed_address','failed_width')]


def provider(lib,ram,report=None):
    build=lib.txm_monitor_input
    build.argtypes=[C.c_void_p,MonitorRead,C.c_void_p,U,U,C.POINTER(MonitorReport)]

    def publish(u,boot):
        # The independent reference gets only the fixture-specific inputs.
        # Its tree, command line, arena and shared object must be reconstructed.
        reference=bytearray(len(boot))
        for lo,hi in ((8,16),(0x20,0x28),(0x40,0x48),(0x60,0x68)):
            reference[lo:hi]=boot[lo:hi]
        errors=[]
        fields=[]
        @MonitorRead
        def read(_,address,out,n):
            try:
                if address<ram.args_va+0x188 and ram.args_va<address+n:
                    off=address-ram.args_va
                    assert 0<=off and off+n<=0x160
                    fields.append((off,n))
                data=ram.read(address,n)
                assert len(data)==n
                C.memmove(out,data,n)
                return 1
            except Exception as exc:
                errors.append((type(exc).__name__,n))
                return 0
        status=MonitorReport()
        rc=build((Y*len(boot)).from_buffer(reference),read,None,
                 ram.monitor_base,ram.args_va,C.byref(status))
        assert not errors and rc==0,(rc,status.count,status.selected,status.resolved,
                                     hex(status.failed_address),status.failed_width,errors)
        assert status.count==len(ram.images) and status.resolved==5
        assert status.command_length==ram.command_bytes and status.used_pages==ram.used
        assert status.catalog.debug_header==ram.header
        assert fields==[(8,8),(0x18,8),(0xd0,0x90),(0x60,8)]
        if report is not None:
            report.update(count=status.count,selected=status.resolved,fields=fields,
                          used_pages=status.used_pages,command_length=status.command_length,
                          images={key:image_dict(obj) for key,obj in zip(
                              ('SPTM','TXM'),status.catalog.images,strict=True)})
        struct.pack_into('<Q',boot,0x58,ram.boot_va+108)
        assert reference==boot
        boot[:]=reference
        u.mem_map(ram.boot_va,PAGE)
        u.mem_write(ram.boot_va,ram.boot)
        arena=struct.unpack_from('<Q',boot,0x30)[0]
        assert not any(arena<a+len(b) and a<arena+0x14000 for a,b in ram.reader.overlays)
    return publish


def diagnostics(lib,ram):
    model=lib.txm_device_model
    model.argtypes=[C.POINTER(log.State),C.c_void_p,C.c_void_p,C.c_size_t,C.POINTER(Y)]

    def consume(u,image,s,data,tree,read,queries,requests):
        assert s.log.bootargs==ram.boot_va+108
        assert bytes(u.mem_read(image+0x10670,8))==struct.pack('<Q',s.log.bootargs)
        assert bytes(u.mem_read(image+0x12500,0x90))==bytes(s.config)
        # Both calls are separate component entries; preserve the original
        # CPU and reuse this actor's actual globals and log backing.
        entry=u.context_save()
        result=diagnostic(model)(u,image,s,data,tree)
        assert result['identity']==1 and len(result['logs'])==2
        u.context_restore(entry)
        seen=[]
        def observe(m,kind,addr,n,value,_):
            start=addr-ram.boot_va
            assert 0<=start<=len(ram.boot)-n
            assert bytes(m.mem_read(addr,n))==ram.boot[start:start+n]
            seen.append((start,n))
        u.hook_add(uc.UC_HOOK_MEM_READ,observe,begin=ram.boot_va,end=ram.boot_va+PAGE-1)
        u.reg_write(arm.UC_ARM64_REG_X0,image+0x833c)
        u.emu_start(image+0x18470,image+0x184ac,count=800)
        stop=u.reg_read(arm.UC_ARM64_REG_PC)-image
        assert stop==0x184ac,hex(stop)
        assert u.reg_read(arm.UC_ARM64_REG_X20)==s.log.bootargs
        assert u.reg_read(arm.UC_ARM64_REG_X0)==ram.command_bytes
        assert seen and any(start<=108+ram.command_bytes<start+n for start,n in seen)
        assert bytes(u.mem_read(ram.boot_va,len(ram.boot)))==ram.boot
        return dict(model=result,command_length=ram.command_bytes,command_reads=seen,
                    stop=hex(stop),same_software_carrier=True)
    return consume


def main():
    case=load(ROOT/'input.json.gz')
    raw,parsed=log.target(case['plan']['images']['TXM']['path'])
    results={}
    seen=set()
    with tempfile.TemporaryDirectory() as tmp:
        fn=cold.build(tmp,('model.c','boot_input.c'))
        lib=C.CDLL(str(Path(tmp)/'cold.so'))
        for actor in ('target','C'):
            with closing(LoaderBacking(case['plan'])) as reader:
                ram=ConstructorPhase(case,actor,reader)
                calls=[]
                row,words=cold.run(fn,case,ram,raw,parsed,entries=2049,shared=ram.shared,
                                   used_pages=ram.used,tree_bytes=ram.serialized,page_calls=calls,
                                   input_provider=provider(lib,ram),consumer=diagnostics(lib,ram))
                assert len(calls)==4 and row['stop']=='0x20894'
                assert [hex(c[1]) for c in calls]==row['external_page_requests']
                results[actor]=dict(source=ram.summary,boot=row)
                seen.update(words)
                print(actor,ram.written,ram.used,len(ram.serialized),row['retired'],
                      row['consumer']['command_length'],row['consumer']['instructions'],flush=True)
    assert results['target']==results['C']
    out=handoff.LIVE/'txm-constructor-input'
    out.mkdir(exist_ok=True)
    write(out/'checks.json',dict(status='PASS_TXM_CONSTRUCTOR_INPUT',actors=results,
          scope='No replay of the SPTM constructor. Independent call ABIs on the cold outputs. '
                'Command-line pointer wiring, list, entry count and arena choice are software inputs. '
                'The command line itself is never exported.',
          words={hex(i):log.read_va(raw,parsed,log.B+i,4).hex() for i in sorted(seen)}))
    print('PASS_TXM_CONSTRUCTOR_INPUT',len(seen))


if __name__=='__main__':
    main()
