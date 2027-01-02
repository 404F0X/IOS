"""Resume the owned KC fixup chain with bounded retirement checkpoints."""
from __future__ import annotations
import argparse
import copy
import ctypes as C
from pathlib import Path
import re

import sptm_xnu_slide_check as prior
from vnode_reference_check import Action,Bus,U,compressed,load,save

entry,stacks,f,A,body=prior.entry,prior.stacks,prior.f,prior.A,prior.body
PARENT=prior.PARENT/"slide-prefix-v2/fixup-scan/first-store"
CALL=0xA8C85C8
HERE=Path(__file__).resolve().parent


class CollectionContext(C.Structure):
    _fields_=[(n,U)for n in ("outer_known_mask","outer_sp","outer_lr",
        "child_known_mask","child_sp","child_lr")]+[(n,C.c_uint)for n in ("outer_active","child_active")]


class ColdReturnContext(C.Structure):
    _fields_=[("next_pc",U),("x16_halfwords_known",C.c_uint),("active",C.c_uint)]


def component_words(d,case,runtime,code,out,component):
    if component=="slide":supported=prior.bind(d,case,runtime,code,out)
    else:
        expected={int(a,16):int(b,16)for a,b in re.findall(
            r"case 0x([0-9a-f]+):\s*(?:\{\s*)?/\* ([0-9A-F]{8})",
            (HERE/("sptm_xnu_"+component+".c")).read_text())}
        if component=="collection":assert 0xA8C8880 in expected and 0xA8C8620 in expected
        else:assert expected[0xA8C4084]==0x00201420
        for off,word in expected.items():
            code.bind(runtime+off)
            assert int.from_bytes(d.main_words[runtime+off],"little")==word
        supported=dict(expected)
        if component=="cold_return":supported.pop(0xA8C4084) # GENTER stays unretired.
        save(out/"word-binding.json",dict(runtime_base=runtime,words=list(code.rows),
            source="own mapped21G93 KC",source_PC_selected=False))
    # Bind external boundary words before any TB translates past the slice.
    boundaries={"slide":(0xA8C8880,0xA8C4074),"collection":(0xA8C85CC,),"cold_return":()}
    for off in boundaries[component]:
        code.bind(runtime+off)
    return supported


def architecture(d,code,kind,pc,operand,carrier):
    if kind!=18:return prior.signing(d,code,kind,pc,operand,carrier)
    assert int.from_bytes(d.main_words[pc],"little")==0xD65F0FFF
    d.cpu.reg_write(A.UC_ARM64_REG_PC,pc)
    d.cpu.reg_write(A.UC_ARM64_REG_SP,carrier)
    d.cpu.reg_write(f.rid(30),operand)
    d.cpu.emu_start(pc,0,count=1)
    value=d.cpu.reg_read(A.UC_ARM64_REG_PC)
    return value,stacks.dt.event(d,pc,18,operand,carrier,value)


def actor(case,saved,own,out,limit):
    mode=case["xnu_fixup_chain"]
    component,engine=mode["component"],mode["engine"]
    journal=None
    if engine=="bulk":
        import sptm_xnu_fetch_journal as traces
        if mode.get("indexed_writes"):
            from sptm_loader_backing import LoaderBacking
            import sptm_xnu_indexed_writes as indexed
            def reader_factory(plan):
                reader=LoaderBacking(plan)
                reader._xnu_indexed_receipt=indexed.enable(reader)
                return reader
            d,refresh,restore_receipt=traces.restore(case,saved,reader_factory=reader_factory)
        else:d,refresh,restore_receipt=traces.restore(case,saved)
    else:d,refresh=prior.restore(case,saved)
    cpu=d.cpu
    runtime=saved["xnu_runtime_base"]
    caller_tags=None
    if own:
        caller_tags=copy.deepcopy(saved.get("xnu_slide_caller_tags"))
        if caller_tags is None:
            source=prior.PARENT/"slide-prefix-v2/C-v1/input-state.json.gz"
            original_c_entry=load(source)
            assert original_c_entry["result"]["stop"]==runtime+prior.START
            caller_tags=dict(known_mask=original_c_entry["final_state"]["known_mask"],
                source=str(source),entry=runtime+prior.START,source_actor="own C prologue input")
    code=entry.KCWords(case,d,runtime)
    rows,paths,events,errors=[],[],[],[]
    materialization_extensions=[]
    try:
        supported=component_words(d,case,runtime,code,out,component)
        if engine=="bulk":journal=traces.install(d,code,out)
        if own:
            @Action
            def action(_,kind,pc,operand,value):
                try:
                    result,event=architecture(d,code,kind,pc,operand,int(value[0]))
                    events.append(event);value[0]=result
                    return 1
                except BaseException as exc:
                    errors.append([hex(pc),repr(exc)]);return 0
            bus=stacks.live.data_bus(d,rows,paths,errors,action)
            lib=body.io.inventory.build(out,("xnu_"+component,))
            state=C.POINTER(stacks.serial.State);result_type=body.dispatch.prior.parse.Result
            initial=stacks.live.regions.state_from(saved["final_state"],stacks.serial.State)
            result,final,steps=result_type(),stacks.serial.State(),U()
            if component in ("collection","cold_return"):
                context_type=CollectionContext if component=="collection"else ColdReturnContext
                context_key="xnu_"+component+"_context"
                fn=getattr(lib,"vm_sptm_xnu_"+component+"_bounded_with_context_reference")
                fn.argtypes=[C.POINTER(Bus),U,U,state,U,C.POINTER(context_type),
                    C.POINTER(result_type),state,C.POINTER(U),C.POINTER(context_type)]
                context,context_out=context_type(),context_type()
                for name,value in saved.get(context_key,{}).items():setattr(context,name,value)
                status=fn(C.byref(bus),runtime,cpu.reg_read(A.UC_ARM64_REG_PC),C.byref(initial),
                    limit,C.byref(context),C.byref(result),C.byref(final),C.byref(steps),C.byref(context_out))
            else:
                fn=lib.vm_sptm_xnu_slide_bounded_with_saved_known_reference
                fn.argtypes=[C.POINTER(Bus),U,U,state,U,U,C.POINTER(result_type),state,C.POINTER(U)]
                status=fn(C.byref(bus),runtime,cpu.reg_read(A.UC_ARM64_REG_PC),C.byref(initial),
                    limit,caller_tags["known_mask"],C.byref(result),C.byref(final),C.byref(steps))
            dump=f.main.image.vr.pl.serial
            if journal is not None:fetches=journal.export();d.pac_fetches=[]
            data=stacks.snapshot(d,saved,rows,paths,events,final.nzcv)
            data.update(result=dump(result),final_state=dump(final),errors=errors,
                instructions=int(steps.value),
                strict=[[status,result.stop,result.missing,result.width]]if status else [],
                original_state_imported=False)
            if component in ("collection","cold_return"):data[context_key]=dump(context_out)
        else:
            missing=[]
            def materialize(u,kind,physical,n,value,_):
                if kind==f.uc.UC_MEM_READ:
                    try:
                        raw=d.main_reader.read(physical,n)
                        if physical>>12!=(physical+n-1)>>12:
                            added=[]
                            for page in range(physical&~0xFFF,((physical+n-1)&~0xFFF)+1,4096):
                                if not any(lo<=page and page+4095<=hi for lo,hi,_ in u.mem_regions()):
                                    u.mem_map(page,4096);d.main_physical_pages.add(page);added.append(page)
                            if added:materialization_extensions.append(dict(
                                pc=u.reg_read(A.UC_ARM64_REG_PC),physical=physical,width=n,pages=added))
                        u.mem_write(physical,raw)
                    except BaseException as exc:
                        missing.append(dict(pc=u.reg_read(A.UC_ARM64_REG_PC),
                            physical=physical,width=n,error=repr(exc),
                            before_read=stacks.live.cpu_frame(u),
                            before_PSTATE=u.reg_read(A.UC_ARM64_REG_PSTATE)))
                        u.emu_stop()
            def missing_page(u,kind,physical,n,value,_):
                u.mem_map(physical&~0xFFF,4096);return True
            cpu.hook_add(f.uc.UC_HOOK_MEM_READ,materialize)
            cpu.hook_add(f.uc.UC_HOOK_MEM_READ_UNMAPPED|f.uc.UC_HOOK_MEM_WRITE_UNMAPPED,missing_page)
            stacks.live.track_memory(d,rows,paths)
            steps,status,strict=0,6,None
            while engine=="single":
                pc=cpu.reg_read(A.UC_ARM64_REG_PC)
                if steps==limit:
                    strict=[[6,pc,0,0]];break
                if pc-runtime not in supported:
                    status=4;strict=[[4,pc,pc,0]];break
                word=int.from_bytes(d.main_words[pc],"little")
                if word in prior.SIGNING:
                    _,event=architecture(d,code,prior.SIGNING[word],pc,
                        cpu.reg_read(f.rid(16)),cpu.reg_read(f.rid(17)))
                    events.append(event)
                elif word in (0xD503237F,0xD65F0FFF):
                    kind=17 if word==0xD503237F else 18
                    _,event=architecture(d,code,kind,pc,cpu.reg_read(f.rid(30)),
                        cpu.reg_read(A.UC_ARM64_REG_SP))
                    events.append(event)
                else:cpu.emu_start(pc,0,count=1)
                if missing:raise RuntimeError(("missing raw backing",missing))
                steps+=1
                if component=="slide" and pc-runtime==CALL:
                    status=4;pc=cpu.reg_read(A.UC_ARM64_REG_PC)
                    strict=[[4,pc,pc,0]];break
                if word==0xD65F0FFF:
                    status=0;pc=cpu.reg_read(A.UC_ARM64_REG_PC);strict=[];break
            if engine=="bulk":
                import sptm_xnu_bulk as bulk
                try:
                    observed=bulk.run(d,code,supported,events,limit,CALL if component=="slide"else None)
                except BaseException as exc:
                    fetch_failure=journal.export()if journal is not None else None
                    if journal is not None:d.pac_fetches=[]
                    failed=stacks.snapshot(d,saved,rows,paths,events,
                        cpu.reg_read(A.UC_ARM64_REG_NZCV)>>28)
                    failed.update(frame=stacks.live.cpu_frame(cpu),missing_backing=missing,
                        failure=repr(exc),fetches=fetch_failure,valid_checkpoint=False,
                        xnu_runtime_base=runtime,source_PC_selected=False)
                    compressed(out/"execution-failure.json.gz",failed)
                    raise RuntimeError(("saved raw execution failure",str(out),missing,repr(exc)))from exc
                steps,status,pc,strict=(observed[k]for k in ("instructions","status","stop","strict"))
                if missing:raise RuntimeError(("missing raw backing",missing))
            if component=="cold_return" and status==4 and pc==runtime+0xA8C4084:
                word=int.from_bytes(d.main_words[pc],"little")
                assert word==0x00201420
                strict=[[4,pc,word,0]]
                if engine=="bulk":observed["strict"]=strict
            frame=stacks.live.cpu_frame(cpu)
            if engine=="single":assert len(d.pac_fetches)==steps,(len(d.pac_fetches),steps)
            if journal is not None:fetches=journal.export();d.pac_fetches=[]
            data=stacks.snapshot(d,saved,rows,paths,events,frame["nzcv"])
            data.update(frame=frame,stop=pc,status=status,strict=strict,instructions=steps)
            if engine=="bulk":data["bulk_observation"]=observed
        if journal is not None:
            data.update(fetches=fetches,fetch_restore=restore_receipt)
        prior.carry(saved,data)
        if caller_tags is not None:data["xnu_slide_caller_tags"]=caller_tags
        data.update(backend_refresh=refresh,xnu_runtime_base=runtime,step_limit=limit,
            checkpoint_is_function_return=False,
            backend_materialization_extensions=materialization_extensions)
        if mode.get("indexed_writes"):
            data["indexed_write_receipt"]=copy.deepcopy(d.main_reader._xnu_indexed_receipt)
        return data
    finally:
        if journal is not None:journal.close()
        code.file.close();d.main_reader.close()


def checkpoint(parent,out,limit,component="slide",engine="single",indexed_writes=False):
    (out/"C-v1").mkdir(parents=True,exist_ok=True)
    case=copy.deepcopy(load(parent/"input.json.gz"))
    case["xnu_fixup_chain"]=dict(parent=str(parent),step_limit=limit,
        source_PC_selected=False,checkpoint_status=6,guest_prefix_reexecuted=0,
        component=component,engine=engine,indexed_writes=indexed_writes)
    if not(out/"input.json.gz").exists():compressed(out/"input.json.gz",case)
    save(out/"experiment.json",dict(hypothesis="owned first-store state resumes actual remaining chain",
        expected="original/C retire same new instructions and reach budget checkpoint or actual callee",
        reject="pointer/frame transplant, supplied fixup result, new architecture input or old guest prefix"))
    for own,path,folder in ((False,out/"target.json.gz",out),(True,out/"C-v1/C.json.gz",out/"C-v1")):
        if path.exists():continue
        saved=load(parent/("C-v1/C.json.gz"if own else"target.json.gz"))
        compressed(folder/"input-state.json.gz",saved)
        compressed(path,actor(case,saved,own,folder,limit))
    target,own=load(out/"target.json.gz"),load(out/"C-v1/C.json.gz")
    assert not own["errors"],own["errors"]
    report=stacks.init.cpu.compare_state(target,own)
    assert target["instructions"]==own["instructions"]
    for name in ("post_guard","source_return_state","xnu_source_state","cold_SP_banks","xnu_runtime_base"):
        assert target[name]==own[name],name
    if component=="slide" and own["result"]["status"]==4 and own["result"]["pending"]["target"]:
        p=own["result"]["pending"];frame=target["frame"]
        assert p["pc"]==target["xnu_runtime_base"]+CALL
        assert p["target"]==frame["pc"] and p["return_pc"]==frame["x"][30]
        for i,a in enumerate(p["arguments"]):
            if p["defined_argument_mask"]>>i&1:assert frame["x"][i]==a,(i,hex(a))
    report.update(status="PASS_XNU_FIXUP_CHAIN_CHECKPOINT",step_limit=limit,
        retired=target["instructions"],checkpoint_status=own["result"]["status"],
        constructor_ABI_gap=["750DC","75D50"],main_caller_connected=False,
        source_PC_selected=False,old_guest_words_reexecuted=0,component=component,engine=engine)
    save(out/"checks.json",report);save(out/"C-v1/checks.json",report)
    return report


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--parent",type=Path,default=PARENT)
    ap.add_argument("--output",type=Path)
    ap.add_argument("--steps",type=int,default=25000)
    ap.add_argument("--chunks",type=int,default=1)
    ap.add_argument("--component",choices=("slide","collection","cold_return"),default="slide")
    ap.add_argument("--engine",choices=("single","bulk"),default="single")
    ap.add_argument("--indexed-writes",action="store_true")
    args=ap.parse_args()
    assert args.steps>=0 and args.chunks>0
    assert not args.indexed_writes or args.engine=="bulk"
    parent=args.parent
    root=args.output or parent/"remaining-chain"
    reports=[]
    for i in range(args.chunks):
        out=root/f"chunk-{i+1:03d}"
        if(out/"checks.json").exists():report=load(out/"checks.json")
        else:report=checkpoint(parent,out,args.steps,args.component,args.engine,args.indexed_writes)
        reports.append(dict(path=str(out),**report))
        print(report["status"],i+1,report["retired"],report["accesses"],report["stop"],
            "status",report["checkpoint_status"],flush=True)
        parent=out
        if report["checkpoint_status"]!=6:break
    save(root/"checks.json",dict(status="PASS_XNU_FIXUP_CHAIN_RUN",chunks=reports,
        new_retirements=sum(r["retired"]for r in reports),
        accesses=sum(r["accesses"]for r in reports),last=str(parent)))


if __name__=="__main__":main()
