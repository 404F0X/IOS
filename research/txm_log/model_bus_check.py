"""Compare the TXM sparse model consumer against the installed cold state."""
from contextlib import closing
import ctypes as C
from pathlib import Path
import struct
import tempfile

import cold_check as cold
from cold_check import U,I,Y,uc,arm,log,load,write,handoff,LoaderBacking
from boot_input_check import provider
from command_check import Read
from model_check import projected_file
from monitor_ap_input_check import ROOT,exits


class Result(C.Structure):
    _fields_=[('property',U),('missing',U)]+[
        (key,I) for key in ('size','stop','width','properties','families')]+[
        ('found',Y),('identity',Y)]


def consume(lib,ram,template):
    lookup=lib.txm_model_bus
    lookup.argtypes=[C.POINTER(log.State),C.c_void_p,U,Read,C.c_void_p,C.POINTER(Result)]

    def run(u,image,state,data,tree,*_):
        s=state.log
        actual=[]
        model=[]
        active=False
        base=s.dt
        before=s.tickets
        def collect(rows,pc,a,n):
            for i in range(0,n,8):
                rows.append((pc,a+i,min(n-i,8)))
        def stage(m,pc,n,_):
            nonlocal active
            if pc==image+0x20ea4: active=True
            if pc in (image+0x20ef8,image+0x20f08): active=False
        def capture(m,kind,a,n,v,_):
            if not active or log.STACK-0x8000<=a<log.STACK: return
            pc=m.reg_read(arm.UC_ARM64_REG_PC)-image
            if image+0x10458<=a<image+0x10468: return
            collect(actual,pc,a,n)
        u.hook_add(uc.UC_HOOK_CODE,stage,begin=image+0x20e64,end=image+0x20fc0)
        u.hook_add(uc.UC_HOOK_MEM_READ,capture)
        u.reg_write(arm.UC_ARM64_REG_X20,image+0x10428)
        sp=u.reg_read(arm.UC_ARM64_REG_SP)
        u.emu_start(image+0x1b23c,image+0x1b258,count=50000)
        stop=u.reg_read(arm.UC_ARM64_REG_PC)-image
        assert stop==0x1b258 and u.reg_read(arm.UC_ARM64_REG_SP)==sp and not active
        seen_tree=[x for x in actual if base<=x[1]<base+s.dt_length]
        assert seen_tree and all(a+n<=base+len(tree) for pc,a,n in seen_tree)
        errors=[]
        @Read
        def read(_,pc,a,n,out):
            try:
                if base<=a<base+s.dt_length:
                    off=a-base
                    if not 0<=off<=len(tree)-n: return 0
                    raw=template[off:off+n] if template is not None else ram.read(a,n)
                else:
                    assert image<=a<image+0x60000
                    raw=ram.read(a,n)
                assert len(raw)==n and bytes(u.mem_read(a,n))==raw
                collect(model,pc,a,n)
                C.memmove(out,raw,n)
                return 1
            except Exception as exc:
                errors.append((hex(pc),type(exc).__name__,n))
                return 0
        result=Result()
        rc=lookup(C.byref(s),data,image,read,None,C.byref(result))
        assert rc==0 and not errors,(rc,hex(result.stop),errors)
        assert result.stop==stop and result.identity==u.mem_read(image+0x1042d,1)[0]
        assert bytes(u.mem_read(s.base,len(data)))==bytes(data)
        assert tuple(struct.unpack('<II',u.mem_read(image+0x5c364,8)))==(s.tickets,s.completed)
        if actual!=model:
            j=next((j for j,(a,b) in enumerate(zip(actual,model)) if a!=b),min(len(actual),len(model)))
            def detail(rows):
                return [(hex(pc),hex(a-(base if base<=a<base+s.dt_length else image)),n)
                        for pc,a,n in rows[max(j-1,0):j+3]]
            raise AssertionError((j,len(actual),len(model),detail(actual),detail(model)))
        return dict(identity=result.identity,found=bool(result.found),messages=s.tickets-before,
                    property_length=result.size,examined=result.properties,families=result.families,
                    root_beats=len(seen_tree),image_beats=len(actual)-len(seen_tree),
                    highest_exclusive=max(a+n-base for pc,a,n in seen_tree),
                    stop=hex(result.stop),matched_read_order=True)
    return run


def main():
    case=load(ROOT/'exit/input.json.gz')
    raw,parsed=log.target(case['plan']['images']['TXM']['path'])
    template,markers=projected_file(case)
    with tempfile.TemporaryDirectory() as tmp:
        fn=cold.build(tmp,('boot_input.c','model_bus.c'))
        lib=C.CDLL(str(Path(tmp)/'cold.so'))
        results={}
        for actor in ('target','C'):
            with closing(LoaderBacking(case['plan'])) as reader:
                ram=exits(case,actor,reader)
                cases={}
                for name,tree in (('saved',ram.serialized),('projected-template',template)):
                    row,_=cold.run(fn,case,ram,raw,parsed,entries=2049,
                                   tree_bytes=tree,shared=ram.shared,used_pages=ram.used,
                                   input_provider=provider(lib,ram),page_calls=[],
                                   consumer=consume(lib,ram,template if name!='saved' else None))
                    result=row['consumer']
                    assert (result['identity'],result['messages'],result['found'])==(
                        (1,2,False) if name=='saved' else (2,1,True))
                    cases[name]=result
                    print(actor,name,result,flush=True)
                results[actor]=cases
    assert results['target']==results['C']
    out=handoff.LIVE/'txm-model-bus'
    out.mkdir(exist_ok=True)
    report=dict(status='PASS_TXM_MODEL_BUS',actors=results,template_length_markers=markers,
                source=str(ROOT),native_boot_admission=False,
                scope='Diagnostic caller ABI on the actual cold result. '
                      'Model receives a read callback only. All tree and comparison constant reads checked.')
    write(out/'checks.json',report)
    print(report['status'])


if __name__=='__main__':
    main()
