"""Bind TXM device selection and the following stores to two real image views."""
from contextlib import closing
import ctypes as C
from pathlib import Path
import struct
import tempfile

import cold_check as cold
from cold_check import U,I,Y,log,arm,uc,load,write,handoff,LoaderBacking
from monitor_ap_input_check import ROOT,exits
from monitor_firmware_check import physical_run
from monitor_start_check import Options,Run,MonitorRead
from model_bus_check import Read,Result
from model_check import projected_file,diagnostic

P=C.c_void_p


class Layout(C.Structure):
    _fields_=[(k,U) for k in ('source','table_link','related_link','missing')]+[
        (k,I) for k in ('branch','stop','width','count')]+[('bytes',Y*64)]


def bind(lib):
    read=lib.txm_monitor_layout
    read.argtypes=[C.POINTER(Options),C.POINTER(Run),MonitorRead,P,C.POINTER(Layout)]
    return read


def project(lib,options,result,read,ctx=None):
    layout=Layout()
    rc=bind(lib)(C.byref(options),C.byref(result),read,ctx,C.byref(layout))
    assert rc==0 and layout.count==64 and layout.stop==0x1b324,(rc,layout.count,hex(layout.stop))
    return layout


def compare(lib,start,case,raw,parsed,ram,template,dt):
    fn=lib.txm_monitor_start
    fn.argtypes=[C.POINTER(Options),MonitorRead,P,P,P,C.c_size_t,C.POINTER(Run)]
    built=[]
    result,arena,_=physical_run(fn,template,dt,after=lambda *a:built.append(project(lib,*a)))
    layout,=built
    model=lib.txm_device_model
    model.argtypes=[C.POINTER(log.State),P,P,C.c_size_t,C.POINTER(Y)]
    lookup=diagnostic(model)
    tree=ram.serialized if template is None else template
    def item(u,boot):
        struct.pack_into('<Q',boot,0x58,ram.boot_va+108)
        assert bytes(boot)==bytes(result.input)
    def consume(u,image,state,data,tree,*_):
        prior=lookup(u,image,state,data,tree)
        assert result.model.identity==prior['identity'] and bytes(result.cold)==bytes(state)
        assert bytes(data)==arena
        bound=u.reg_read(arm.UC_ARM64_REG_X20)
        assert bound==image+0x10428
        expected=bytearray(u.mem_read(bound,0x180))
        expected[0x128:0x168]=bytes(layout.bytes)
        struct.pack_into('<Q',expected,0x168,layout.table_link)
        struct.pack_into('<Q',expected,0x178,layout.related_link)
        pcs,accesses=[],[]
        def trace(m,kind,a,n,value,_):
            pc=m.reg_read(arm.UC_ARM64_REG_PC)-image
            accesses.append((kind==uc.UC_MEM_WRITE,pc,a,n))
        u.hook_add(uc.UC_HOOK_CODE,lambda m,pc,n,c:pcs.append(pc-image))
        u.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,trace)
        u.emu_start(image+0x1b258,image+0x1b324,count=100)
        assert u.reg_read(arm.UC_ARM64_REG_PC)==image+layout.stop
        assert bytes(u.mem_read(bound,len(expected)))==expected
        assert bytes(u.mem_read(state.log.base,len(arena)))==arena
        assert layout.branch in pcs and u.reg_read(arm.UC_ARM64_REG_X9)==layout.source
        def byte_order(rows):
            return [(w,pc,a+i) for w,pc,a,n in rows for i in range(n)]
        ops=[(False,0x1b258,bound+5,1),(False,0x1b274,image+0x1b4d0+result.model.identity*4,4)]
        for off in (0,32):
            pc=0x1b304+off//4
            ops.extend([(False,pc,layout.source+off,32),(True,pc+4,bound+0x128+off,32)])
        ops.extend([(True,0x1b318,bound+0x168,8),(True,0x1b320,bound+0x178,8)])
        assert byte_order(ops)==byte_order(accesses)
        # Withhold one source lane. The preceding pair must remain, and
        # incomplete pair bytes and the two links must not be committed.
        @Read
        def lane(_,pc,a,n,out):
            if a==layout.source+48: return 0
            C.memmove(out,bytes(u.mem_read(a,n)),n)
            return 1
        partial=Layout()
        apply=lib.txm_model_layout_read
        apply.argtypes=[C.POINTER(Result),U,Read,P,C.POINTER(Layout)]
        rc=apply(C.byref(result.model),image,lane,None,C.byref(partial))
        assert rc==1 and partial.count==32 and partial.stop==0x1b30c
        assert partial.width==16 and partial.missing==layout.source+48
        assert bytes(partial.bytes[:32])==bytes(layout.bytes[:32])
        assert partial.table_link==partial.related_link==0
        return dict(identity=result.model.identity,branch=hex(layout.branch),source=hex(layout.source-image),
                    suffix_instructions=len(pcs),copied=layout.count,links=2,state_bytes=len(expected),
                    ordered_read_bytes=69,ordered_write_bytes=80,stop=hex(layout.stop),
                    incomplete_pair_committed_bytes=partial.count)
    row,_=cold.run(start,case,ram,raw,parsed,entries=2049,tree_bytes=tree,
                   shared=ram.shared,used_pages=ram.used,input_provider=item,
                   consumer=consume,page_calls=[])
    return row['consumer']


def main():
    case=load(ROOT/'exit/input.json.gz')
    raw,parsed=log.target(case['plan']['images']['TXM']['path'])
    template,_=projected_file(case)
    dt,=[r for r in case['plan']['rows'] if r['name']=='DeviceTree']
    outputs={}
    with tempfile.TemporaryDirectory() as tmp,closing(LoaderBacking(case['plan'])) as reader:
        start=cold.build(tmp,('boot_input.c','model.c','model_bus.c','model_layout.c',
                              'monitor_start.c','../vm_bootstrap/monitor_regions.c'))
        lib=C.CDLL(str(Path(tmp)/'cold.so'))
        ram=exits(case,'target',reader)
        for name,data in [('saved',None),('firmware',template)]:
            outputs[name]=compare(lib,start,case,raw,parsed,ram,data,dt)
            print(name,outputs[name],flush=True)
    assert outputs['saved']['source']!=outputs['firmware']['source']
    out=handoff.LIVE/'txm-model-layout'
    out.mkdir(exist_ok=True)
    write(out/'checks.json',dict(status='PASS_TXM_DEVICE_TABLE',cases=outputs,
          scope='From the model ABI to the following helper call. Two observed device classes. '
                'No effect after the call is assumed. The template uses the private length projection.'))
    print('PASS_TXM_DEVICE_TABLE')


if __name__=='__main__':
    main()
