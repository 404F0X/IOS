"""Resume each own completed KC GENTER at the fixed SPTM GPR-save prefix.

No earlier guest executes. MRS values come from each actor's reconstructed
original-source handle; PAN and PAC execute on that actor's retained CPU.
The first SIMD instruction at608F0 is bound, but remains unretired.
"""
from __future__ import annotations

import argparse
import copy
import ctypes as C
from pathlib import Path
import re

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
import sptm_xnu_entry_check as entry
import sptm_xnu_slide_check as slide
from sptm_fixups_source import SourceAfterGENTER
from sptm_loader_backing import LoaderBacking
from sptm_xnu_indexed_writes import enable
from vnode_reference_check import Action, Bus, U, compressed, load, save

stacks, f, A, body = entry.stacks, entry.f, entry.A, entry.body
HERE = Path(__file__).resolve().parent
START, SIMD = 0x603F8, 0x608F0
MRS = {0xD53EFAA8, 0xD53EFB2A, 0xD53EFB28}


def words():
    expected = {int(a,16):int(b,16) for a,b in re.findall(
        r"case 0x([0-9a-f]+):\s*/\* ([0-9A-F]{8})",
        (HERE/"sptm_fixups_complete.c").read_text())}
    expected = {off:word for off,word in expected.items() if not 0x608F0<=off<=0x60938}
    assert len(expected)==65 and expected[START]==0xD500409F
    assert SIMD not in expected
    return expected


def build(out):
    return body.io.inventory.build(out,("fixups_complete",))


def restore(case,completed,*,require_genter_boundary=True):
    """Keep the legacy SPTM fetch hook; restore current, not cold XNU, SP banks."""
    regions = stacks.live.regions
    original_factory = regions.live.LoaderBacking
    def factory(plan):
        reader = LoaderBacking(plan)
        reader._xnu_indexed_receipt = enable(reader)
        return reader
    regions.live.LoaderBacking = factory
    try:
        d = entry.restore(case,completed)
    finally:
        regions.live.LoaderBacking = original_factory
    try:
        cpu = d.cpu
        frame = completed["frame"]
        pstate = completed["architecture"]["PSTATE"]
        banks = completed["current_SP_banks"]
        assert completed["GENTER_event"]["completed"]
        if require_genter_boundary:assert completed["guest_GENTER_retirements"]==1
        assert banks["known_mask"] & (1 << (pstate&1))
        assert frame["sp"]==banks["sp"][pstate&1]
        if "final_state" in completed:
            own = completed["final_state"]
            assert own["x"]==frame["x"] and own["sp"]==frame["sp"] and own["nzcv"]==frame["nzcv"]
        cpu.reg_write(A.UC_ARM64_REG_PSTATE,pstate)
        cpu.reg_write(A.UC_ARM64_REG_SP_EL0,banks["sp"][0])
        cpu.reg_write(A.UC_ARM64_REG_SP_EL1,banks["sp"][1])
        cpu.reg_write(A.UC_ARM64_REG_SP,frame["sp"])
        assert stacks.live.cpu_frame(cpu)=={name:frame[name]for name in stacks.live.cpu_frame(cpu)}
        assert cpu.reg_read(A.UC_ARM64_REG_PSTATE)==pstate
        assert [cpu.reg_read(A.UC_ARM64_REG_SP_EL0),cpu.reg_read(A.UC_ARM64_REG_SP_EL1)]==banks["sp"]
        refresh = entry.cold_refresh(d)
        assert [cpu.reg_read(A.UC_ARM64_REG_SP_EL0),cpu.reg_read(A.UC_ARM64_REG_SP_EL1)]==banks["sp"]
        return d,refresh
    except BaseException:
        d.main_reader.close()
        raise


def bind(case,d,out):
    """Bind all65 C words and the unretired SIMD boundary to own mapped bytes."""
    base = f.base(case)
    expected = words()
    firmware = Path(body.FIRMWARE)
    decoder = Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    rows = []
    with firmware.open("rb") as stream:
        for offset in sorted(set(expected)|{SIMD}):
            pc = base+offset
            pa,path = stacks.live.translate(d,pc)
            raw = d.main_reader.read(pa,4)
            file_offset = offset-0x4000
            stream.seek(file_offset)
            assert len(raw)==4 and raw==stream.read(4),(hex(pc),"own backing/file mismatch")
            word = int.from_bytes(raw,"little")
            if offset in expected:assert word==expected[offset],(hex(offset),hex(word))
            else:assert word==0x6D052528 # STP D8,D9,[X9,#50]
            page = pa&~0xFFF
            if not any(lo<=page<=hi for lo,hi,_ in d.cpu.mem_regions()):
                d.cpu.mem_map(page,4096)
                d.main_physical_pages.add(page)
            d.cpu.mem_write(pa,raw)
            decoded = list(decoder.disasm(raw,pc))
            inst = decoded[0]if decoded else None
            d.main_words[pc] = raw
            d.main_decoded[pc] = (inst.mnemonic,inst.op_str)if inst else("unknown",raw.hex())
            rows.append(dict(pc=pc,offset=offset,physical=pa,path=path,file_offset=file_offset,
                word=raw.hex(),assembly="unknown"if inst is None else inst.mnemonic+" "+inst.op_str,
                supported=offset in expected))
    save(out/"word-binding.json",dict(SPTM_base=base,firmware=str(firmware),
        source="own current VA->PA and LoaderBacking raw bytes equal fixed T8132 file",
        file_offset_rule="offset-0x4000",supported_words=len(expected),words=rows,
        unretired_SIMD_boundary=base+SIMD,source_PC_selected=False))
    return expected,{row["pc"]:row for row in rows}


def architecture(d,source,binding,kind,pc,operand,carrier=0):
    cpu = d.cpu
    word = int.from_bytes(d.main_words[pc],"little")
    cpu.reg_write(A.UC_ARM64_REG_PC,pc)
    fetch_start = len(d.pac_fetches)
    if kind==12:
        assert word in MRS and operand==word
        known,value,event = source.call(kind,pc,operand)
        if known:
            cpu.reg_write(f.rid(word&31),value)
            cpu.reg_write(A.UC_ARM64_REG_PC,pc+4)
            row = binding[pc]
            d.pac_fetches.append({key:row[key]for key in ("pc","physical","word","path")})
            event = dict(event,CPU_GPR_PC_projected=True,instruction_retired=True,
                projection="same actor's original-source MRS value; no native hardware MRS")
        return known,value,event
    if kind==13:
        assert word==0xD500409F and operand==0
        try:cpu.emu_start(pc,0,count=1)
        except f.uc.UcError as exc:
            return False,0,dict(kind=13,pc=pc,word=word,operand=0,value=0,known=False,
                raw_fetch_records=len(d.pac_fetches)-fetch_start,
                execution="actual retained-CPU MSR PAN,#0",pending=dict(
                    kind="native-instruction",error=repr(exc),error_number=exc.errno))
        assert cpu.reg_read(A.UC_ARM64_REG_PC)==pc+4
        return True,0,dict(kind=13,pc=pc,word=word,operand=0,value=0,known=True,
            execution="actual retained-CPU MSR PAN,#0")
    assert kind==17 and word==0xD503237F
    cpu.reg_write(f.rid(30),operand)
    cpu.reg_write(A.UC_ARM64_REG_SP,carrier)
    try:cpu.emu_start(pc,0,count=1)
    except f.uc.UcError as exc:
        event = stacks.dt.event(d,pc,17,operand,carrier,0)
        event.update(known=False,raw_fetch_records=len(d.pac_fetches)-fetch_start,
            pending=dict(kind="native-instruction",error=repr(exc),
            error_number=exc.errno))
        return False,0,event
    value = cpu.reg_read(f.rid(30))
    return True,value,stacks.dt.event(d,pc,17,operand,carrier,value)


def _original(d,source,binding,supported,base,events,rows,paths,limit):
    cpu = d.cpu
    missing = []
    def materialize(u,kind,physical,n,value,_):
        if kind!=f.uc.UC_MEM_READ:return
        try:u.mem_write(physical,d.main_reader.read(physical,n))
        except BaseException as exc:
            missing.append(dict(pc=u.reg_read(A.UC_ARM64_REG_PC),physical=physical,
                width=n,error=repr(exc)))
            u.emu_stop()
    def missing_page(u,kind,physical,n,value,_):
        d.main_reader._bounds(physical,n)
        u.mem_map(physical&~0xFFF,4096)
        return True
    cpu.hook_add(f.uc.UC_HOOK_MEM_READ,materialize)
    cpu.hook_add(f.uc.UC_HOOK_MEM_READ_UNMAPPED|f.uc.UC_HOOK_MEM_WRITE_UNMAPPED,missing_page)
    stacks.live.track_memory(d,rows,paths)
    steps = 0
    while True:
        pc = cpu.reg_read(A.UC_ARM64_REG_PC)
        if steps==limit:return 6,pc,[[6,pc,0,0]],steps
        if pc-base not in supported:return 4,pc,[[4,pc,pc,0]],steps
        word = int.from_bytes(d.main_words[pc],"little")
        if word in MRS or word in (0xD500409F,0xD503237F):
            kind = 12 if word in MRS else 13 if word==0xD500409F else 17
            operand = word if kind==12 else 0 if kind==13 else cpu.reg_read(f.rid(30))
            known,_,event = architecture(d,source,binding,kind,pc,operand,
                cpu.reg_read(A.UC_ARM64_REG_SP)if kind==17 else 0)
            events.append(event)
            if not known:return 3,pc,[[3,pc,word,0]],steps
        else:
            before = stacks.live.cpu_frame(cpu)
            cpu.emu_start(pc,0,count=1)
            if missing:raise RuntimeError(("strict own backing read",missing,before))
        steps += 1


def actor(case,before,completed,own,out,limit,*,exit_dir=None,vbar_dir=None):
    out = Path(out);out.mkdir(parents=True,exist_ok=True)
    d,refresh = restore(case,completed)
    source = None
    rows,paths,events,errors = [],[],[],[]
    base = f.base(case)
    try:
        assert d.cpu.reg_read(A.UC_ARM64_REG_PC)==base+START
        supported,binding = bind(case,d,out)
        source = SourceAfterGENTER(case,before,completed,own,d,out/"source",
            exit_dir=exit_dir,vbar_dir=vbar_dir)
        assert not d.pac_fetches
        source_before = source.state()
        if own:
            @Action
            def action(_,kind,pc,operand,value):
                try:
                    known,result,event = architecture(d,source,binding,kind,pc,operand,int(value[0]))
                    events.append(event)
                    if known:value[0]=result
                    return int(known)
                except BaseException as exc:
                    errors.append([hex(pc),repr(exc)]);return 0
            bus = stacks.live.data_bus(d,rows,paths,errors,action)
            lib = build(out)
            fn = lib.vm_sptm_fixups_complete_bounded_reference
            state,result_type = stacks.serial.State,body.dispatch.prior.parse.Result
            fn.argtypes = [C.POINTER(Bus),U,U,C.POINTER(state),U,
                C.POINTER(result_type),C.POINTER(state),C.POINTER(U)]
            fn.restype = C.c_int
            initial = stacks.live.regions.state_from(completed["final_state"],state)
            result,final,retired = result_type(),state(),U()
            status = fn(C.byref(bus),base,base+START,C.byref(initial),limit,
                C.byref(result),C.byref(final),C.byref(retired))
            assert status==result.status
            pc,steps = int(result.stop),int(retired.value)
            strict = [[status,pc,int(result.missing),int(result.width)]]if status else []
            dump = f.main.image.vr.pl.serial
            data = dict(result=dump(result),final_state=dump(final),errors=errors,
                original_state_imported=False,
                frame=dict(pc=pc,sp=int(final.sp),x=list(final.x),nzcv=int(final.nzcv),
                    q=stacks.live.cpu_frame(d.cpu)["q"]),
                frame_origin="own C final_state plus own unchanged retained SIMD bank")
            flags = int(final.nzcv)
        else:
            status,pc,strict,steps = _original(d,source,binding,supported,base,events,rows,paths,limit)
            frame = stacks.live.cpu_frame(d.cpu)
            data = dict(frame=frame,status=status,stop=pc)
            flags = frame["nzcv"]
        expected_fetches = (sum(event.get("raw_fetch_records",int(event.get("known",True)))
            for event in events)if own else steps+sum(event.get("raw_fetch_records",0)
                for event in events if not event.get("known",True)))
        assert len(d.pac_fetches)==expected_fetches,(len(d.pac_fetches),expected_fetches)
        source_after = source.state()
        pstate = (d.cpu.reg_read(A.UC_ARM64_REG_PSTATE)&0x0FFFFFFF)|(flags<<28)
        banks = dict(sp=[d.cpu.reg_read(A.UC_ARM64_REG_SP_EL0),
            d.cpu.reg_read(A.UC_ARM64_REG_SP_EL1)],known_mask=completed["current_SP_banks"]["known_mask"])
        assert banks["sp"]==completed["current_SP_banks"]["sp"]
        receipt = copy.deepcopy(d.main_reader._xnu_indexed_receipt)
        snapshot = stacks.snapshot(d,completed,rows,paths,events,flags)
        snapshot.update(data)
        slide.carry(completed,snapshot)
        snapshot["architecture"] = dict(snapshot["architecture"],PSTATE=pstate)
        snapshot.update(instructions=steps,strict=strict,source_before=source_before,
            source_after=source_after,current_SP_banks=banks,backend_refresh=refresh,
            indexed_write_receipt=receipt,xnu_runtime_base=completed["xnu_runtime_base"],
            GENTER_event=copy.deepcopy(completed["GENTER_event"]),
            source_provider="same-handle original m1n1 source MRS reads",
            source_MRS_native_hardware=False,native_hardware_completion=False,
            guest_GENTER_retirements=0,old_guest_words_reexecuted=0,
            old_CPU_maintenance_reexecuted=0,SPTM_destination_instructions=steps,
            unretired_SIMD_boundary=base+SIMD,step_limit=limit,
            own_input_SIMD=completed["frame"]["q"],
            retained_SIMD=stacks.live.cpu_frame(d.cpu)["q"],
            raw_fetch_records=len(d.pac_fetches),SIMD_instructions_retired=0)
        if source_after["source_state"] is not None:
            current = source_after["source_state"]
            snapshot["xnu_source_state"] = copy.deepcopy(current)
            for key in ("post_guard","guarded_slots","control_slots"):
                snapshot[key] = copy.deepcopy(current[key])
        return snapshot
    finally:
        if source is not None:source.close()
        d.main_reader.close()


def compare(target,own):
    assert not own["errors"],own["errors"]
    report = stacks.init.cpu.compare_state(target,own)
    assert target["instructions"]==own["instructions"]
    for key in ("source_before","source_after","current_SP_banks","post_guard",
                "guarded_slots","control_slots","xnu_source_state","xnu_runtime_base"):
        assert target[key]==own[key],key
    assert target["frame"]["q"]==target["retained_SIMD"]==target["own_input_SIMD"]
    # The C component has no SIMD output. Its own input bank is retained;
    # target SIMD bytes are never supplied to the C actor.
    assert own["SIMD_instructions_retired"]==0
    assert own["retained_SIMD"]==own["own_input_SIMD"]
    r = own["result"]
    boundary = target["stop"]==target["unretired_SIMD_boundary"] and r["status"]==4
    report.update(status="PASS_FIXUPS_COMPLETE_GPR_PREFIX"if boundary else
        "PASS_FIXUPS_COMPLETE_STRICT_CHECKPOINT",retired=target["instructions"],
        reached_first_SIMD=boundary,strict=own["strict"],source_MRS_native_hardware=False,
        source_MRS_reads=sum(event["kind"]==12 for event in own["architecture_events"]),
        source_MRS_known=sum(event["kind"]==12 and event["known"]for event in own["architecture_events"]),
        native_hardware_completion=False,old_guest_words_reexecuted=0,
        old_CPU_maintenance_reexecuted=0,original_state_imported_into_C=False,
        SIMD_instructions_retired=0)
    return report


def prepare(out):
    out = Path(out);out.mkdir(parents=True,exist_ok=True)
    build(out)
    expected = words()
    binding = []
    with Path(body.FIRMWARE).open("rb") as stream:
        for offset,word in sorted(expected.items()):
            stream.seek(offset-0x4000)
            assert stream.read(4)==word.to_bytes(4,"little"),(hex(offset),hex(word))
            binding.append(dict(offset=offset,file_offset=offset-0x4000,word=word))
        stream.seek(SIMD-0x4000)
        assert stream.read(4)==(0x6D052528).to_bytes(4,"little")
    save(out/"fixed-word-binding.json",dict(firmware=str(body.FIRMWARE),words=binding,
        SIMD_boundary=dict(offset=SIMD,file_offset=SIMD-0x4000,word=0x6D052528),
        CPU_executed=False,own_mapped_binding="required again from each actual restored actor"))
    receipt = dict(status="PREPARED_FIXUPS_COMPLETE_CHECKER",C_supported_words=len(words()),
        entry=START,unretired_SIMD_boundary=SIMD,guest_words_executed=0,
        source_calls_executed=0,required_parent="actual completed own GENTER checker scope",
        required_files=["input.json.gz","input-state.json.gz","target.json.gz",
            "C-v1/input-state.json.gz","C-v1/C.json.gz"],
        source_API="SourceAfterGENTER(case,before,completed,own,d,out,exit_dir=None,vbar_dir=None)",
        MRS_words={hex(word):"ESR_GL1"if word==0xD53EFAA8 else
            "TPIDR_GL2 -> own HOST SCXTNUM_EL1"for word in sorted(MRS)},
        first_unimplemented_input="SIMD D8/D9 state and subsequent instructions at608F0")
    save(out/"preparation.json",receipt)
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent",type=Path,help="actual completed XNU GENTER checker output")
    parser.add_argument("--output",type=Path)
    parser.add_argument("--steps",type=int,default=200)
    parser.add_argument("--exit-parent",type=Path)
    parser.add_argument("--vbar-parent",type=Path)
    parser.add_argument("--prepare-only",action="store_true")
    parser.add_argument("--targets-only",action="store_true")
    args = parser.parse_args()
    if args.steps<0:parser.error("--steps must be nonnegative")
    if args.prepare_only:
        out = args.output or body.Q/"sptm-fixups-complete/prepare"
        receipt = prepare(out)
        print(receipt["status"],receipt["C_supported_words"],flush=True)
        return
    if args.parent is None:parser.error("--parent is required for execution")
    out = args.output or args.parent/"fixups-complete"
    co = out/"C-v1";co.mkdir(parents=True,exist_ok=True)
    case = copy.deepcopy(load(args.parent/"input.json.gz"))
    case["fixups_complete_prefix"] = dict(parent=str(args.parent),step_limit=args.steps,
        entry=START,unretired_SIMD_boundary=SIMD,source_PC_selected=False,
        old_guest_words_reexecuted=0,indexed_restore=True)
    ip = out/"input.json.gz"
    if not ip.exists():compressed(ip,case)
    assert load(ip)==case
    for own,path,folder in ((False,out/"target.json.gz",out),(True,co/"C.json.gz",co)):
        if path.exists():continue
        name = "C-v1/C.json.gz"if own else "target.json.gz"
        before_name = "C-v1/input-state.json.gz"if own else "input-state.json.gz"
        completed,before = load(args.parent/name),load(args.parent/before_name)
        compressed(folder/"input-state.json.gz",completed)
        compressed(folder/"genter-input-state.json.gz",before)
        compressed(path,actor(case,before,completed,own,folder,args.steps,
            exit_dir=args.exit_parent,vbar_dir=args.vbar_parent))
        if not own and args.targets_only:return
    target,own = load(out/"target.json.gz"),load(co/"C.json.gz")
    report = compare(target,own)
    save(out/"checks.json",report);save(co/"checks.json",report)
    print(report["status"],report["retired"],report["accesses"],report["stop"],flush=True)


if __name__=="__main__":main()
