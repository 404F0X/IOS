"""Apply original m1n1 GENTER to two independently retained cold-return frames.

This checks two uses of the same source architecture provider, not independent
GENTER hardware implementations. Input is a completed cold_return scope at the
still-unretired KC A8C4084. No preceding guest or destination SPTM word runs.
"""
from __future__ import annotations

import argparse
import copy
from pathlib import Path

import sptm_xnu_genter_source as source
import sptm_xnu_fetch_journal as traces
import sptm_xnu_slide_check as slide
from sptm_loader_backing import LoaderBacking
import sptm_xnu_indexed_writes as indexed
from vnode_reference_check import compressed, load, save

entry,stacks,f,A = source.entry,source.stacks,source.f,source.A


def reader_factory(plan):
    reader = LoaderBacking(plan)
    reader._xnu_indexed_receipt = indexed.enable(reader)
    return reader


def _full_frame(d,saved,own):
    """C GPRs/tags come only from its final_state; SIMD from its own CPU."""
    live = stacks.live.cpu_frame(d.cpu)
    pstate = d.cpu.reg_read(A.UC_ARM64_REG_PSTATE)
    if own:
        state = saved["final_state"]
        assert live["x"] == state["x"] and live["sp"] == state["sp"]
        assert live["nzcv"] == state["nzcv"]
        frame = {key:copy.deepcopy(state[key]) for key in
                 ("x","sp","nzcv","known_mask","sp_known","nzcv_known")}
        frame.update(pc=live["pc"],q=live["q"],pstate=pstate)
        receipt = dict(GPRs="own final_state",tags="own final_state",SIMD="own restored CPU bank",
            SIMD_copied_from_target=False,own_saved_frame_SIMD_present="q"in saved.get("frame",{}))
        if "q"in saved.get("frame",{}):assert live["q"] == saved["frame"]["q"]
    else:
        frame = dict(live,pstate=pstate)
        assert live == {key:saved["frame"][key] for key in live}
        receipt = dict(GPRs="own retained original CPU",SIMD="own retained original CPU",
                       SIMD_copied_from_C=False)
    return frame,receipt


def _keys(cpu):
    return {name:cpu.cpr_read(*encoding)for name,encoding in f.mmu.prior.KEY_ENCODINGS.items()}


def project(d,frame):
    """Project the full successful source result, then refresh native hflags."""
    cpu = d.cpu
    before = stacks.live.cpu_frame(cpu)
    pstate_before = cpu.reg_read(A.UC_ARM64_REG_PSTATE)
    banks_before = [cpu.reg_read(A.UC_ARM64_REG_SP_EL0),cpu.reg_read(A.UC_ARM64_REG_SP_EL1)]
    roots,keys = stacks.live.context.banks(cpu),_keys(cpu)
    banks = frame["SP_banks"]
    assert banks["known_mask"] & (1 << (frame["pstate"]&1))
    assert frame["sp"] == banks["sp"][frame["pstate"]&1]
    # All values below are the same actor's complete source-returned frame.
    for index,value in enumerate(frame["x"]):cpu.reg_write(f.rid(index),value)
    raw = bytes.fromhex(frame["q"])
    assert len(raw)==512
    for index in range(32):
        cpu.reg_write(A.UC_ARM64_REG_Q0+index,int.from_bytes(raw[index*16:index*16+16],"little"))
    cpu.reg_write(A.UC_ARM64_REG_PSTATE,frame["pstate"])
    cpu.reg_write(A.UC_ARM64_REG_SP_EL0,banks["sp"][0])
    cpu.reg_write(A.UC_ARM64_REG_SP_EL1,banks["sp"][1])
    cpu.reg_write(A.UC_ARM64_REG_SP,frame["sp"])
    cpu.reg_write(A.UC_ARM64_REG_PC,frame["pc"])
    after_writes = stacks.live.cpu_frame(cpu)
    assert after_writes == {key:frame[key] for key in after_writes}
    assert cpu.reg_read(A.UC_ARM64_REG_PSTATE) == frame["pstate"]
    assert [cpu.reg_read(A.UC_ARM64_REG_SP_EL0),cpu.reg_read(A.UC_ARM64_REG_SP_EL1)] == banks["sp"]
    assert stacks.live.context.banks(cpu)==roots and _keys(cpu)==keys
    refresh = entry.cold_refresh(d)
    assert stacks.live.cpu_frame(cpu)==after_writes
    assert cpu.reg_read(A.UC_ARM64_REG_PSTATE)==frame["pstate"]
    assert [cpu.reg_read(A.UC_ARM64_REG_SP_EL0),cpu.reg_read(A.UC_ARM64_REG_SP_EL1)] == banks["sp"]
    assert stacks.live.context.banks(cpu)==roots and _keys(cpu)==keys
    return dict(before_CPU=before,before_PSTATE=pstate_before,before_SP_banks=banks_before,
        source_frame=copy.deepcopy(frame),after_CPU=after_writes,after_PSTATE=frame["pstate"],
        after_SP_banks=copy.deepcopy(banks),roots_before=roots,roots_after=stacks.live.context.banks(cpu),
        keys_before=keys,keys_after=_keys(cpu),backend_refresh=refresh,
        projected=True,guest_words_executed_by_projection=0)


def _next_backing(d,frame):
    result = dict(pc=frame["pc"],SPTM_instruction_executed=False)
    try:
        pa,path = stacks.live.translate(d,frame["pc"])
        raw = d.main_reader.read(pa,4)
        result.update(physical=pa,path=path,word=raw.hex(),backed=True)
        if frame["pc"]in d.main_words:
            result["matches_existing_SPTM_binding"] = raw==d.main_words[frame["pc"]]
    except Exception as exc:
        result.update(backed=False,pending=dict(kind="next-instruction-backing",error=repr(exc)))
    return result


def actor(case,saved,own,out,*,exit_dir=None,vbar_dir=None,indexed_writes=True):
    """One architecture-provider call, zero destination guest instructions."""
    out = Path(out);out.mkdir(parents=True,exist_ok=True)
    d,refresh,restore_receipt = traces.restore(case,saved,
        reader_factory=reader_factory if indexed_writes else None)
    cpu = d.cpu
    runtime = saved["xnu_runtime_base"]
    pc = runtime+source.OFFSET
    assert cpu.reg_read(A.UC_ARM64_REG_PC)==pc
    code = entry.KCWords(case,d,runtime)
    provider = None
    rows,paths = [],[]
    try:
        code.bind(pc) # Raw binding remains authoritative even without a decoder mnemonic.
        assert int.from_bytes(d.main_words[pc],"little")==source.WORD
        full,frame_origin = _full_frame(d,saved,own)
        frame_origin["declared_initial_software_SIMD"] = case.get("main_unused_raw_SIMD")
        save(out/"input-frame.json",dict(frame=full,origin=frame_origin))
        before_cpu = stacks.live.cpu_frame(cpu)
        before_pstate = cpu.reg_read(A.UC_ARM64_REG_PSTATE)
        before_banks = [cpu.reg_read(A.UC_ARM64_REG_SP_EL0),cpu.reg_read(A.UC_ARM64_REG_SP_EL1)]
        before_roots,before_keys = stacks.live.context.banks(cpu),_keys(cpu)
        provider = source.Source(case,saved,own,d,out/"source",exit_dir=exit_dir,vbar_dir=vbar_dir)
        assert not d.pac_fetches
        stacks.live.track_memory(d,rows,paths)
        before_source = provider.state()
        answer = provider.enter(pc,source.WORD,full)
        # Source executes its new maintenance helpers but leaves guest frame
        # projection to this caller, including on partially completed failures.
        assert stacks.live.cpu_frame(cpu)==before_cpu
        assert cpu.reg_read(A.UC_ARM64_REG_PSTATE)==before_pstate
        assert [cpu.reg_read(A.UC_ARM64_REG_SP_EL0),cpu.reg_read(A.UC_ARM64_REG_SP_EL1)]==before_banks
        assert stacks.live.context.banks(cpu)==before_roots and _keys(cpu)==before_keys
        event = answer.get("event",dict(kind="GENTER",pc=pc,word=source.WORD,
            completed=False,pending=answer["pending"],frame_in=copy.deepcopy(full),frame_out=None,
            source_before=before_source,source_after=provider.state(),source_events=answer["events"],
            maintenance_helpers=[],native_hardware_completion=False,CPU_frame_projected=False))
        helpers = event["maintenance_helpers"]
        assert len(d.pac_fetches)==len(helpers),(len(d.pac_fetches),len(helpers))
        for fetch,helper in zip(d.pac_fetches,helpers):
            assert (fetch["pc"],fetch["physical"],fetch["word"],fetch["path"]) == (
                helper["helper_pc"],helper["physical"],helper["word"].to_bytes(4,"little").hex(),helper["path"])
        # Freeze the source-only result before projecting its complete frame.
        save(out/"source-result-before-projection.json",answer)
        projection = dict(projected=False,before_CPU=before_cpu,before_PSTATE=before_pstate,
            before_SP_banks=before_banks,reason=answer["pending"])
        next_entry = None
        if answer["completed"]:
            assert answer["frame"]["x"]==full["x"] and answer["frame"]["q"]==full["q"]
            projection = project(d,answer["frame"])
            row = code.rows[-1]
            d.pac_fetches.append({key:row[key]for key in ("pc","physical","word","path")})
            event = dict(event,CPU_frame_projected=True,projection=projection,
                execution="original pinned m1n1 GENTER architecture provider; own complete frame projection")
            next_entry = dict(frame=copy.deepcopy(answer["frame"]),
                source_state=provider.state(),own_backing=_next_backing(d,answer["frame"]),
                origin="original source GENTER return frame; destination SPTM not executed",
                standard_pauth_keys=_keys(cpu),roots=stacks.live.context.banks(cpu),
                native_hardware_completion=False)
            compressed(out/"next-entry-frame.json.gz",next_entry)
        else:
            assert answer["frame"] is None
            assert stacks.live.cpu_frame(cpu)==before_cpu
        save(out/"projection.json",projection)
        save(out/"source-state.json",provider.state())
        frame = stacks.live.cpu_frame(cpu)
        pstate = cpu.reg_read(A.UC_ARM64_REG_PSTATE)
        completed = bool(answer["completed"])
        stop = frame["pc"]
        status,missing = (0,0)if completed else(3,source.WORD)
        data = stacks.snapshot(d,saved,rows,paths,[event],frame["nzcv"])
        slide.carry(saved,data)
        data["architecture"] = dict(data["architecture"],PSTATE=pstate)
        after_source = provider.state()
        data.update(frame=frame,stop=stop,status=status,strict=[]if completed else[[3,pc,source.WORD,0]],
            instructions=int(completed),guest_GENTER_retirements=int(completed),
            new_CPU_maintenance_helper_words=len(helpers),raw_fetch_records=len(d.pac_fetches),
            source_provider="original m1n1 "+source.PIN,source_pin=source.PIN,
            source_provider_calls=1,independent_GENTER_hardware_validation=False,
            source_before=before_source,source_after=after_source,GENTER_event=event,
            pending=answer["pending"],projection=projection,own_input_frame_origin=frame_origin,
            current_SP_banks=copy.deepcopy(answer["frame"]["SP_banks"])if completed else
                dict(sp=before_banks,known_mask=saved["cold_SP_banks"]["known_mask"]),
            post_guard=copy.deepcopy(after_source["post_guard"]),
            guarded_slots=copy.deepcopy(after_source["guarded_slots"]),
            control_slots=copy.deepcopy(after_source["control_slots"]),
            xnu_source_state=copy.deepcopy(after_source),xnu_runtime_base=runtime,
            next_SPTM_entry=next_entry,SPTM_destination_instructions=0,
            old_guest_words_reexecuted=0,old_CPU_maintenance_reexecuted=0,
            source_PC_selected=False,native_boot_admission=False,
            backend_refresh_on_restore=refresh,fetch_restore=restore_receipt)
        if indexed_writes:data["indexed_write_receipt"]=copy.deepcopy(d.main_reader._xnu_indexed_receipt)
        if own:
            final = copy.deepcopy(saved["final_state"])
            final.update(x=list(frame["x"]),sp=frame["sp"],nzcv=frame["nzcv"])
            if completed:final["sp_known"]=1
            result = entry.body.dispatch.prior.parse.Result()
            result.status=status;result.stop=stop;result.missing=missing;result.width=0
            result.reads=sum(row[0]=="r"for row in rows)
            result.writes=sum(row[0]=="w"for row in rows)
            result.actions=1;result.value=final["x"][0]
            dump=f.main.image.vr.pl.serial
            data.update(final_state=final,result=dump(result),errors=[],original_state_imported=False)
        return data
    finally:
        if provider is not None:provider.close()
        code.file.close();d.main_reader.close()


def compare(target,own):
    """Frame/source consistency for the shared provider; not a hardware test."""
    assert not own["errors"]
    assert target["status"]==own["result"]["status"]
    assert target["stop"]==own["result"]["stop"] and target["strict"]==own["strict"]
    for name in ("accesses","translated_accesses","architecture","standard_pauth_keys",
                 "software_cpu_bank_after","source_after","post_guard","guarded_slots","control_slots",
                 "current_SP_banks","guest_GENTER_retirements","new_CPU_maintenance_helper_words"):
        assert target[name]==own[name],name
    assert stacks.init.cpu.prior.memory_runs(target["overlays"])==stacks.init.cpu.prior.memory_runs(own["overlays"])
    a,b = target["frame"],own["final_state"]
    for key in ("sp","nzcv"):assert a[key]==b[key],key
    for index,value in enumerate(b["x"]):
        if b["known_mask"]>>index&1:assert a["x"][index]==value,("known GPR",index)
    for saved in (target,own):
        before,after=saved["GENTER_event"]["frame_in"],saved["frame"]
        assert before["x"]==after["x"] and before["q"]==after["q"]
        assert saved["instructions"]==saved["guest_GENTER_retirements"]
        assert saved["raw_fetch_records"]==saved["instructions"]+saved["new_CPU_maintenance_helper_words"]
        assert saved["SPTM_destination_instructions"]==0
    ta,ca=target["GENTER_event"],own["GENTER_event"]
    assert ta["source_events"]==ca["source_events"]
    assert ta["maintenance_helpers"]==ca["maintenance_helpers"]
    completed=target["guest_GENTER_retirements"]==1
    return dict(status="PASS_SHARED_SOURCE_GENTER_FRAME_CONSISTENCY"if completed else
        "PASS_SHARED_SOURCE_GENTER_STRICT_DEPENDENCY",completed=completed,
        source_provider=target["source_provider"],two_actor_consistency=True,
        independent_GENTER_hardware_validation=False,native_hardware_completion=False,
        guest_GENTER_retirements_per_actor=target["guest_GENTER_retirements"],
        new_CPU_maintenance_helpers_per_actor=target["new_CPU_maintenance_helper_words"],
        ordered_accesses=len(target["accesses"]),actual_boundary=hex(target["stop"]),
        known_GPR_mask=hex(b["known_mask"]),SIMD_preserved_from_each_own_input=True,
        cross_actor_SIMD_carriers_equal=target["frame"]["q"]==own["frame"]["q"],
        pending=target["pending"],SPTM_destination_instructions=0,
        old_guest_words_reexecuted=0,source_PC_selected=False)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent",type=Path,required=True,help="real completed cold_return chunk at KC A8C4084")
    parser.add_argument("--output",type=Path)
    parser.add_argument("--exit-parent",type=Path,default=entry.PARENT)
    parser.add_argument("--vbar-parent",type=Path)
    parser.add_argument("--targets-only",action="store_true")
    parser.add_argument("--legacy-writes",action="store_true")
    args=parser.parse_args()
    out=args.output or args.parent/"genter-source"
    co=out/"C-v1";co.mkdir(parents=True,exist_ok=True)
    case=copy.deepcopy(load(args.parent/"input.json.gz"))
    assert case["xnu_fixup_chain"]["component"]=="cold_return"
    case["xnu_source_GENTER"]=dict(parent=str(args.parent),entry=source.OFFSET,
        source_pin=source.PIN,source_PC_selected=False,architecture_provider="original m1n1 source",
        independent_hardware_validation=False,SPTM_destination_instructions=0,
        indexed_writes=not args.legacy_writes)
    ip=out/"input.json.gz"
    if not ip.exists():compressed(ip,case)
    assert load(ip)==case
    save(out/"experiment.json",dict(hypothesis="own cold-return frames reconstruct the same source bank and request its actual GENTER transition",
        expected="complete source result projects each own frame or preserves its strict dependency",
        reject="scalar PC success, target frame copied into C, old guest replay or native hardware completion claim"))
    for own,path,folder in ((False,out/"target.json.gz",out),(True,co/"C.json.gz",co)):
        if path.exists():continue
        saved=load(args.parent/("C-v1/C.json.gz"if own else"target.json.gz"))
        pc=saved.get("stop",saved.get("result",{}).get("stop"))
        assert pc==saved["xnu_runtime_base"]+source.OFFSET
        assert saved["strict"]==[[4,pc,source.WORD,0]]
        compressed(folder/"input-state.json.gz",saved)
        compressed(path,actor(case,saved,own,folder,exit_dir=args.exit_parent,
            vbar_dir=args.vbar_parent,indexed_writes=not args.legacy_writes))
        if not own and args.targets_only:return
    target,own=load(out/"target.json.gz"),load(co/"C.json.gz")
    report=compare(target,own)
    save(out/"checks.json",report);save(co/"checks.json",report)
    print(report["status"],report["guest_GENTER_retirements_per_actor"],
          report["new_CPU_maintenance_helpers_per_actor"],report["actual_boundary"],flush=True)


if __name__=="__main__":main()
