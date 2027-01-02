"""Continue the own saved FIXUPS_COMPLETE frame through the real dispatcher."""
from __future__ import annotations
import argparse
import copy
import ctypes as C
from pathlib import Path
import re

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
import sptm_fixups_save_check as live
from sptm_fixups_source import REGISTERS
from vnode_reference_check import Action, Bus, U, compressed, load, save

stacks,f,A,body=live.stacks,live.f,live.A,live.body
START,NEXT=0x8EE70,0x60320

def words():
    source=(live.prior.HERE/"sptm_fixups_dispatch.c").read_text()
    found={int(a,16):int(b,16)for a,b in re.findall(
        r"case 0x([0-9a-f]+):\s*(?:\{\s*)?/\* ([0-9A-F]{8})",source)}
    assert START in found and NEXT not in found
    return found

def bind(case,d,out):
    supported=words()
    all_words=live.words()[1]|supported|{NEXT:0xD63F097F}
    base=f.base(case);rows=[]
    decoder=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    with Path(body.FIRMWARE).open("rb")as stream:
        for off,word in sorted(all_words.items()):
            pc=base+off;pa,path=stacks.live.translate(d,pc)
            raw=d.main_reader.read(pa,4);stream.seek(off-0x4000)
            assert raw==stream.read(4)==word.to_bytes(4,"little"),(hex(off),raw.hex(),hex(word))
            page=pa&~4095
            if not any(lo<=page<=hi for lo,hi,_ in d.cpu.mem_regions()):
                d.cpu.mem_map(page,4096);d.main_physical_pages.add(page)
            d.cpu.mem_write(pa,raw);d.main_words[pc]=raw
            decoded=list(decoder.disasm(raw,pc));inst=decoded[0]if decoded else None
            d.main_decoded[pc]=(inst.mnemonic,inst.op_str)if inst else("unknown",raw.hex())
            rows.append(dict(pc=pc,physical=pa,path=path,word=raw.hex(),offset=off,
                file_offset=off-0x4000,supported=off in supported,
                assembly=None if inst is None else inst.mnemonic+" "+inst.op_str))
    save(out/"word-binding.json",dict(firmware=str(body.FIRMWARE),words=rows,
        executable_words=len(supported),source_PC_selected=False))
    return supported,{row["pc"]:row for row in rows}

def kind_for(word):
    if word&0xFFE00000==0xD5200000:return 12
    if word in(0xD50040BF,0xD51B4228):return 13
    if word==0xD503237F:return 17
    if word==0xD50323FF:return 22
    if word==0xD71F0AE8:return 23
    return None

def architecture(d,source,binding,kind,pc,operand,carrier=0):
    cpu=d.cpu;word=int.from_bytes(d.main_words[pc],"little")
    assert kind_for(word)==kind,(kind,hex(word))
    cpu.reg_write(A.UC_ARM64_REG_PC,pc)
    if kind==12 and word&0xFFFFFFE0 in REGISTERS:
        known,value,event=source.call(kind,pc,operand)
        if known:
            cpu.reg_write(f.rid(word&31),value);cpu.reg_write(A.UC_ARM64_REG_PC,pc+4)
            row=binding[pc]
            d.pac_fetches.append({key:row[key]for key in("pc","physical","word","path")})
            event=dict(event,CPU_GPR_PC_projected=True,instruction_retired=True)
        return known,value,event
    if kind==12:assert operand==word
    elif kind==13:
        cpu.reg_write(A.UC_ARM64_REG_SP,carrier)
        if word==0xD51B4228:cpu.reg_write(f.rid(8),operand)
        else:assert word==0xD50040BF and operand==0
    elif kind in(17,22):
        cpu.reg_write(f.rid(30),operand);cpu.reg_write(A.UC_ARM64_REG_SP,carrier)
    elif kind==23:
        cpu.reg_write(f.rid(23),operand);cpu.reg_write(f.rid(8),carrier)
    before=dict(frame=stacks.live.cpu_frame(cpu),PSTATE=cpu.reg_read(A.UC_ARM64_REG_PSTATE))
    start=len(d.pac_fetches)
    try:cpu.emu_start(pc,0,count=1)
    except f.uc.UcError as exc:
        return False,0,dict(kind=kind,pc=pc,word=word,operand=operand,known=False,value=0,
            before=before,raw_fetch_records=len(d.pac_fetches)-start,
            pending=dict(kind="actual-instruction",error=repr(exc),error_number=exc.errno))
    if kind==12:value=cpu.reg_read(f.rid(word&31))
    elif kind==13:value=cpu.reg_read(A.UC_ARM64_REG_SP)
    elif kind in(17,22):value=cpu.reg_read(f.rid(30))
    else:value=cpu.reg_read(A.UC_ARM64_REG_PC)
    return True,value,dict(kind=kind,pc=pc,word=word,operand=operand,carrier=carrier,
        value=value,known=True,execution="actual retained-CPU instruction",before=before,
        after=dict(frame=stacks.live.cpu_frame(cpu),PSTATE=cpu.reg_read(A.UC_ARM64_REG_PSTATE)))

def original(d,source,binding,supported,base,rows,paths,events,limit):
    cpu=d.cpu;missing=[]
    def read(u,kind,pa,n,value,_):
        if kind!=f.uc.UC_MEM_READ:return
        try:
            raw=d.main_reader.read(pa,n)
            for page in range(pa&~4095,((pa+n-1)&~4095)+1,4096):
                if not any(lo<=page<=hi for lo,hi,_ in u.mem_regions()):
                    u.mem_map(page,4096);d.main_physical_pages.add(page)
            u.mem_write(pa,raw)
        except BaseException as exc:
            missing.append(dict(pc=u.reg_read(A.UC_ARM64_REG_PC),physical=pa,width=n,error=repr(exc)))
            u.emu_stop()
    def page(u,kind,pa,n,value,_):
        d.main_reader._bounds(pa,n);u.mem_map(pa&~4095,4096);return True
    cpu.hook_add(f.uc.UC_HOOK_MEM_READ,read)
    cpu.hook_add(f.uc.UC_HOOK_MEM_READ_UNMAPPED|f.uc.UC_HOOK_MEM_WRITE_UNMAPPED,page)
    stacks.live.track_memory(d,rows,paths)
    steps=0
    while True:
        pc=cpu.reg_read(A.UC_ARM64_REG_PC)
        if steps==limit:return 6,pc,[[6,pc,0,0]],steps
        if pc-base not in supported:return 4,pc,[[4,pc,pc,0]],steps
        word=int.from_bytes(d.main_words[pc],"little")
        kind=kind_for(word)
        if kind is not None:
            carrier=cpu.reg_read(A.UC_ARM64_REG_SP)
            if kind==12:operand=word
            elif kind==13:operand=cpu.reg_read(f.rid(8))if word==0xD51B4228 else 0
            elif kind in(17,22):operand=cpu.reg_read(f.rid(30))
            else:operand=cpu.reg_read(f.rid(23));carrier=cpu.reg_read(f.rid(8))
            known,_,event=architecture(d,source,binding,kind,pc,operand,carrier)
            events.append(event)
            if not known:return 3,pc,[[3,pc,word,0]],steps
        else:cpu.emu_start(pc,0,count=1)
        if missing:raise RuntimeError(("own backing read",missing))
        steps+=1

def actor(case,current,genter_before,genter_completed,own,out,limit,entry_offset=START):
    out=Path(out);out.mkdir(parents=True,exist_ok=True)
    d,refresh=live.prior.restore(case,current,require_genter_boundary=False)
    source=None;rows,paths,events,errors=[],[],[],[];base=f.base(case)
    try:
        assert d.cpu.reg_read(A.UC_ARM64_REG_PC)==base+entry_offset
        supported,binding=bind(case,d,out)
        source=live.reconstruct(case,current,genter_before,genter_completed,own,d,out/"source")
        source_before=source.state();initial_q=stacks.live.cpu_frame(d.cpu)["q"]
        assert not d.pac_fetches
        if own:
            @Action
            def action(_,kind,pc,operand,value):
                try:
                    known,result,event=architecture(d,source,binding,kind,pc,operand,int(value[0]))
                    events.append(event)
                    if known:value[0]=result
                    return int(known)
                except BaseException as exc:
                    errors.append([hex(pc),repr(exc)]);return 0
            bus=stacks.live.data_bus(d,rows,paths,errors,action)
            lib=body.io.inventory.build(out,("fixups_dispatch",))
            fn=lib.vm_sptm_fixups_dispatch_reference
            state,result_type=stacks.serial.State,body.dispatch.prior.parse.Result
            fn.argtypes=[C.POINTER(Bus),U,U,C.POINTER(state),U,
                C.POINTER(result_type),C.POINTER(state),C.POINTER(U)]
            fn.restype=C.c_int
            initial=stacks.live.regions.state_from(current["final_state"],state)
            result,final,retired=result_type(),state(),U()
            status=fn(C.byref(bus),base,base+entry_offset,C.byref(initial),limit,
                C.byref(result),C.byref(final),C.byref(retired))
            pc,steps=int(result.stop),int(retired.value)
            strict=[[status,pc,int(result.missing),int(result.width)]]if status else[]
            dump=f.main.image.vr.pl.serial
            data=dict(result=dump(result),final_state=dump(final),errors=errors,original_state_imported=False)
            for i,value in enumerate(final.x):d.cpu.reg_write(f.rid(i),int(value))
            d.cpu.reg_write(A.UC_ARM64_REG_SP,int(final.sp))
            d.cpu.reg_write(A.UC_ARM64_REG_PC,pc)
            d.cpu.reg_write(A.UC_ARM64_REG_NZCV,int(final.nzcv)<<28)
        else:
            status,pc,strict,steps=original(d,source,binding,supported,base,rows,paths,events,limit)
            data=dict(status=status,stop=pc)
        frame=stacks.live.cpu_frame(d.cpu)
        pstate=d.cpu.reg_read(A.UC_ARM64_REG_PSTATE)
        raw=[d.cpu.reg_read(A.UC_ARM64_REG_SP_EL0),d.cpu.reg_read(A.UC_ARM64_REG_SP_EL1)]
        banks=dict(sp=list(raw),known_mask=current["current_SP_banks"]["known_mask"])
        banks["sp"][pstate&1]=frame["sp"]
        source_after=source.state();receipt=copy.deepcopy(d.main_reader._xnu_indexed_receipt)
        snap=stacks.snapshot(d,current,rows,paths,events,frame["nzcv"])
        snap.update(data,frame=frame);live.prior.slide.carry(current,snap)
        snap["architecture"]=dict(snap["architecture"],PSTATE=pstate)
        snap.update(instructions=steps,strict=strict,source_before=source_before,source_after=source_after,
            current_SP_banks=banks,raw_backend_SP_bank_slots=raw,backend_refresh=refresh,
            indexed_write_receipt=receipt,xnu_runtime_base=current["xnu_runtime_base"],
            GENTER_event=copy.deepcopy(current["GENTER_event"]),guest_GENTER_retirements=0,
            old_guest_words_reexecuted=0,old_CPU_maintenance_reexecuted=0,
            source_MRS_native_hardware=False,native_hardware_completion=False,
            unretired_authenticated_handler_call=base+NEXT,step_limit=limit,
            raw_fetch_records=len(d.pac_fetches),own_input_SIMD=initial_q,retained_SIMD=frame["q"])
        snap["source_readproof_chain"]=copy.deepcopy([
            e for e in current.get("source_readproof_chain",current["architecture_events"])
            if e["kind"]==12 and e.get("source_register")in REGISTERS.values()]+[
            e for e in events if e["kind"]==12 and e.get("source_register")in REGISTERS.values()])
        src=source_after["source_state"];snap["xnu_source_state"]=copy.deepcopy(src)
        for key in("post_guard","guarded_slots","control_slots"):snap[key]=copy.deepcopy(src[key])
        return snap
    finally:
        if source is not None:source.close()
        d.main_reader.close()

def compare(target,own):
    assert not own["errors"],own["errors"]
    # Native action diagnostics retain each CPU's complete opaque carriers.
    # C executes its other GPR arithmetic in C, so only action operands,
    # modifiers, returned values and fetches are its architecture interface.
    # Preserve original receipts; compare their semantic action projection.
    projected=[]
    for actor in(target,own):
        copy_actor=dict(actor)
        copy_actor["architecture_events"]=[{k:v for k,v in e.items()if k not in("before","after")}
            for e in actor["architecture_events"]]
        projected.append(copy_actor)
    report=stacks.init.cpu.compare_state(*projected)
    for key in("instructions","source_before","source_after","current_SP_banks","post_guard",
               "guarded_slots","control_slots","xnu_source_state"):
        assert target[key]==own[key],key
    for actor in(target,own):assert actor["frame"]["q"]==actor["own_input_SIMD"]==actor["retained_SIMD"]
    boundary=target["stop"]==target["unretired_authenticated_handler_call"]and own["result"]["status"]==4
    report.update(status="PASS_FIXUPS_REQUEST_DISPATCH"if boundary else"PASS_FIXUPS_DISPATCH_STRICT",
        retired=target["instructions"],reached_handler_authentication=boundary,strict=own["strict"],
        old_guest_words_reexecuted=0,old_CPU_maintenance_reexecuted=0,original_state_imported_into_C=False,
        native_hardware_completion=False)
    return report

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--parent",type=Path,required=True)
    p.add_argument("--genter-parent",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--steps",type=int,default=2000)
    p.add_argument("--entry-offset",type=lambda value:int(value,0),default=START)
    p.add_argument("--targets-only",action="store_true")
    args=p.parse_args()
    if args.steps<0:p.error("steps must be nonnegative")
    out=args.output;co=out/"C-v1";co.mkdir(parents=True,exist_ok=True)
    case=copy.deepcopy(load(args.parent/"input.json.gz"))
    case["fixups_dispatch"]=dict(parent=str(args.parent),entry=args.entry_offset,step_limit=args.steps,
        source_PC_selected=False,genter_parent=str(args.genter_parent))
    ip=out/"input.json.gz"
    if not ip.exists():compressed(ip,case)
    assert load(ip)==case
    for own,path,folder,name in((False,out/"target.json.gz",out,"target.json.gz"),
                               (True,co/"C.json.gz",co,"C-v1/C.json.gz")):
        if path.exists():continue
        current=load(args.parent/name)
        before=load(args.genter_parent/("C-v1/input-state.json.gz"if own else"input-state.json.gz"))
        completed=load(args.genter_parent/name)
        compressed(folder/"input-state.json.gz",current)
        compressed(path,actor(case,current,before,completed,own,folder,args.steps,args.entry_offset))
        if not own and args.targets_only:return
    report=compare(load(out/"target.json.gz"),load(co/"C.json.gz"))
    save(out/"checks.json",report);save(co/"checks.json",report)
    print(report["status"],report["retired"],report["accesses"],report["stop"],flush=True)

if __name__=="__main__":main()
