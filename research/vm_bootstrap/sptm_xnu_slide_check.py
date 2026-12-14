"""Continue the real cold-entry BL into the KC slide producer's first block."""
from __future__ import annotations
import argparse
import copy
import ctypes as C
from pathlib import Path
import re

import sptm_xnu_entry_check as entry
from vnode_reference_check import Action, Bus, U, compressed, load, save

stacks,f,A,body=entry.stacks,entry.f,entry.A,entry.body
HERE=Path(__file__).resolve().parent
START=0xA8C8010
SIGNING={0xD503211F:21,0xD503215F:22,0xDAC10A11:31,0xDAC10E11:32}
PARENT=entry.PARENT/"xnu-entry/vbar-source/cold-stacks"


def restore(case,saved):
    d=entry.restore(case,saved)
    banks=saved["cold_SP_banks"]
    assert banks["known_mask"]==3 and banks["pstate"]&1==0
    d.cpu.reg_write(A.UC_ARM64_REG_SP_EL1,banks["sp"][1])
    refresh=entry.cold_refresh(d)
    assert d.cpu.reg_read(A.UC_ARM64_REG_SP_EL1)==banks["sp"][1]
    return d,refresh


def carry(saved,data):
    for name in ("post_guard","guarded_slots","control_slots","source_pin","source_return_state",
                 "xnu_source_state","cold_SP_banks"):
        if name in saved:data[name]=copy.deepcopy(saved[name])
    data.update(source_PC_selected=False,old_guest_words_reexecuted=0,source_bank_calls=0,
        actual_main=False,caller_ABI_gap=["750DC","75D50"])


def bind(d,case,runtime,code,out):
    expected={int(a,16):int(b,16) for a,b in re.findall(
        r"case 0x([0-9a-f]+):\s*(?:\{\s*)?/\* ([0-9A-F]{8})",(HERE/"sptm_xnu_slide.c").read_text())}
    assert START in expected and len(expected)>=28
    for off,word in expected.items():
        code.bind(runtime+off)
        assert int.from_bytes(d.main_words[runtime+off],"little")==word,(hex(off),hex(word))
    save(out/"word-binding.json",dict(runtime_base=runtime,words=code.rows,
        source="own mapped KC words and fixed21G93 file",source_PC_selected=False,
        public_source="xnu-10063.141.1/osfmk/arm64/sptm/arm_init_sptm.c:217..275"))
    return expected


def pac(d,code,pc,lr,modifier):
    assert int.from_bytes(d.main_words[pc],"little")==0xD503237F
    d.cpu.reg_write(A.UC_ARM64_REG_PC,pc)
    d.cpu.reg_write(A.UC_ARM64_REG_SP,modifier)
    d.cpu.reg_write(f.rid(30),lr)
    d.cpu.emu_start(pc,0,count=1)
    result=d.cpu.reg_read(f.rid(30))
    return result,stacks.dt.event(d,pc,17,lr,modifier,result)


def signing(d,code,kind,pc,operand,carrier):
    if kind==17:return pac(d,code,pc,operand,carrier)
    word=int.from_bytes(d.main_words[pc],"little")
    assert SIGNING[word]==kind
    d.cpu.reg_write(A.UC_ARM64_REG_PC,pc)
    d.cpu.reg_write(f.rid(16),operand)
    d.cpu.reg_write(f.rid(17),carrier)
    d.cpu.emu_start(pc,0,count=1)
    result=d.cpu.reg_read(f.rid(17))
    return result,dict(pc=pc,kind=kind,word=word,operand=operand,
        input_pointer=carrier,value=result,execution="actual retained-CPU bound KC signing word")


def actor(case,saved,own,out):
    d,refresh=restore(case,saved);cpu=d.cpu
    runtime=saved.get("xnu_runtime_base",cpu.reg_read(A.UC_ARM64_REG_PC)-START)
    code=entry.KCWords(case,d,runtime)
    rows,paths,events,errors=[],[],[],[]
    try:
        supported=bind(d,case,runtime,code,out)
        if own:
            @Action
            def action(_,kind,pc,operand,value):
                try:
                    result,event=signing(d,code,kind,pc,operand,int(value[0]))
                    events.append(event);value[0]=result
                    return 1
                except BaseException as exc:
                    errors.append([hex(pc),repr(exc)]);return 0
            bus=stacks.live.data_bus(d,rows,paths,errors,action)
            fn=body.io.inventory.build(out,("xnu_slide",)).vm_sptm_xnu_slide_reference
            state=C.POINTER(stacks.serial.State);result_type=body.dispatch.prior.parse.Result
            fn.argtypes=[C.POINTER(Bus),U,U,state,C.POINTER(result_type),state]
            initial=stacks.live.regions.state_from(saved["final_state"],stacks.serial.State)
            result,final=result_type(),stacks.serial.State()
            status=fn(C.byref(bus),runtime,cpu.reg_read(A.UC_ARM64_REG_PC),
                C.byref(initial),C.byref(result),C.byref(final))
            dump=f.main.image.vr.pl.serial
            data=stacks.snapshot(d,saved,rows,paths,events,final.nzcv)
            data.update(result=dump(result),final_state=dump(final),errors=errors,
                strict=[[status,result.stop,result.missing,result.width]] if status else [],
                original_state_imported=False)
        else:
            missing=[]
            def materialize(u,kind,physical,n,value,_):
                if kind!=f.uc.UC_MEM_READ:return
                try:
                    raw=d.main_reader.read(physical,n)
                    u.mem_write(physical,raw)
                except BaseException as exc:
                    missing.append(dict(pc=u.reg_read(A.UC_ARM64_REG_PC),physical=physical,
                        width=n,error=repr(exc)))
                    u.emu_stop()
            def missing_page(u,kind,physical,n,value,_):
                page=physical&~0xFFF
                u.mem_map(page,4096);return True
            cpu.hook_add(f.uc.UC_HOOK_MEM_READ,materialize)
            cpu.hook_add(f.uc.UC_HOOK_MEM_READ_UNMAPPED|f.uc.UC_HOOK_MEM_WRITE_UNMAPPED,missing_page)
            stacks.live.track_memory(d,rows,paths)
            while (pc:=cpu.reg_read(A.UC_ARM64_REG_PC))-runtime in supported:
                before=stacks.live.cpu_frame(cpu)
                word=int.from_bytes(d.main_words[pc],"little")
                if word==0xD503237F:
                    _,event=pac(d,code,pc,cpu.reg_read(f.rid(30)),cpu.reg_read(A.UC_ARM64_REG_SP))
                    events.append(event)
                elif word in SIGNING:
                    _,event=signing(d,code,SIGNING[word],pc,cpu.reg_read(f.rid(16)),cpu.reg_read(f.rid(17)))
                    events.append(event)
                else:
                    cpu.emu_start(pc,0,count=1)
                if missing:raise RuntimeError(("strict read requires saved before-frame",missing,before))
            frame=stacks.live.cpu_frame(cpu)
            data=stacks.snapshot(d,saved,rows,paths,events,frame["nzcv"])
            data.update(frame=frame,stop=pc,status=4,strict=[[4,pc,pc,0]],
                instructions=len(d.pac_fetches))
        carry(saved,data)
        data["backend_refresh"]=refresh
        data["xnu_runtime_base"]=runtime
        return data
    finally:
        code.file.close();d.main_reader.close()


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--parent",type=Path,default=PARENT)
    ap.add_argument("--output",type=Path)
    ap.add_argument("--targets-only",action="store_true")
    args=ap.parse_args()
    out=args.output or args.parent/"slide-prefix"
    (out/"C-v1").mkdir(parents=True,exist_ok=True)
    case=copy.deepcopy(load(args.parent/"input.json.gz"))
    case["xnu_slide_prefix"]=dict(parent=str(args.parent),source_PC_selected=False,
        raw_memory_supplied=False,old_guest_words_reexecuted=0)
    compressed(out/"input.json.gz",case)
    save(out/"experiment.json",dict(
        hypothesis="real cold-entry BL consumes own mapped stack and BootKC image to derive slide/header",
        expected="same known CPU, ordered physical accesses and RAM through first supported prefix",
        reject="new fixture bytes, target-to-C state transfer, selected entry or successful callee service"))
    for own,path,folder in ((False,out/"target.json.gz",out),(True,out/"C-v1/C.json.gz",out/"C-v1")):
        if path.exists():continue
        saved=load(args.parent/("C-v1/C.json.gz" if own else "target.json.gz"))
        compressed(folder/"input-state.json.gz",saved)
        compressed(path,actor(case,saved,own,folder))
        if not own and args.targets_only:return
    target,own=load(out/"target.json.gz"),load(out/"C-v1/C.json.gz")
    assert not own["errors"],own["errors"]
    report=stacks.init.cpu.compare_state(target,own)
    for name in ("post_guard","source_return_state","xnu_source_state","cold_SP_banks"):
        assert target[name]==own[name],name
    report.update(status="PASS_XNU_SLIDE_ACTUAL_CALLER_PREFIX",source_PC_selected=False,
        constructor_ABI_gap=["750DC","75D50"],main_caller_connected=False,
        old_guest_words_reexecuted=0,actual_boundary=hex(target["stop"]))
    save(out/"checks.json",report);save(out/"C-v1/checks.json",report)
    print(report["status"],report["instructions"],report["accesses"],report["actual_boundary"],flush=True)


if __name__=="__main__":main()
