"""Own post-GEXIT m1n1 source handle for KC FIXUPS_COMPLETE GENTER.

Source(case,saved,own,d,out,*,exit_dir=None,vbar_dir=None) reconstructs only
source calls and old maintenance readproofs; current CPU execution is retained.
enter(pc,word,frame) consumes a COMPLETE own frame (pc,x[31],sp,nzcv,q,pstate),
returns a complete frame/world result, and does not project it onto the CPU.
The caller owns actual frame projection/retirement. No Bus scalar completion.
SP_EL1 is taken from the own restored CPU bank, separately from EL1t's SP_EL0.
"""
from __future__ import annotations

import argparse
import copy
from pathlib import Path

import sptm_xnu_entry_check as entry
from sptm_xnu_entry_source import Source as RebuiltSource
from sptm_genter_source import build, genter_abi
from sptm_entry_sprr_source import PIN, SOURCE_DIR, _function
from sptm_guarded_entry_domain import Runtime
from vnode_reference_check import load, save

stacks, f, A = entry.stacks, entry.f, entry.A
OFFSET, WORD = 0xA8C4084, 0x00201420
FIXED_PIN = "1c6e5d8914628250709350418546f6bdc426f8cd"
REQUIRED_FRAME = ("pc", "x", "sp", "nzcv", "q", "pstate")


def prepare(out):
    """Compile the existing original GENTER extraction; execute no source call."""
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    assert PIN == FIXED_PIN
    library = build(out / "genter-source")
    primary = (SOURCE_DIR / "src_hv_hv_sprr.c").read_text()
    functions = {}
    for name in ("hv_gxf_genter", "hv_sprr_switch_world", "hv_sprr_switch_tables"):
        line, text = _function(primary, name)
        functions[name] = dict(file=str(SOURCE_DIR / "src_hv_hv_sprr.c"), line=line)
        if name in ("hv_gxf_genter", "hv_sprr_switch_world"):
            assert "ctx->regs" not in text
    image = Path(entry.body.FIRMWARE).parent / "build-21G93/kernel/kernelcache.release.ipad16.payload"
    with image.open("rb") as stream:
        stream.seek(0x38C0084)
        assert stream.read(4) == WORD.to_bytes(4, "little")
    receipt = dict(compiled=True, library=str(library.resolve()), source_pin=PIN,
        original_functions=functions, ABI=genter_abi(0, WORD),
        KC_binding=dict(image=str(image),file_offset=0x38C0084,offset=OFFSET,word=WORD),
        frame_input="own complete frame; HVC ELR=PC+4; imm=0; ctx.sp[1]=own SP_EL1",
        GPR_and_SIMD_effect="original admitted GENTER/switch-world bodies do not write ctx.regs or SIMD",
        unresolved=["sprr_switch_mmu:different-source-MMU", "hv_sprr_build:MMU-on-shadow-tables",
                    "any missing original HOST callback input"],
        source_calls_executed=0,guest_words_executed=0)
    save(out / "preparation.json", receipt)
    return receipt


class _Readproof:
    """Consume a previous actor's callbacks without reexecuting its sysops."""
    def __init__(self, source, old):
        self.source, self.host = source, source.host
        self.expected = iter(old["source_events"])
        self.maintenance = iter(old["new_maintenance"])

    @property
    def events(self): return self.host.events

    @property
    def pending(self): return self.host.pending

    @pending.setter
    def pending(self, value): self.host.pending = value

    def event(self, kind, name, operand):
        old = next(self.expected)
        assert (kind,name,operand) == (old["kind"],old["name"],old["operand"])
        if kind == "sysop":
            helper = next(self.maintenance)
            assert helper["operation"] == name
            pa,path = stacks.live.translate(self.source.d,helper["helper_pc"])
            assert (pa,path) == (helper["physical"],helper["path"])
            assert int.from_bytes(self.source.d.main_reader.read(pa,4),"little") == helper["word"]
            self.source.p.prior.maintenance_events.append(copy.deepcopy(helper))
        provenance = self.host.provenance
        try:
            self.host.provenance = old["provenance"]
            value = self.host.event(kind,name,operand)
        finally:
            self.host.provenance = provenance
        assert value == old["value"] and self.host.events[-1] == old
        return value

    def finish(self):
        assert list(self.expected) == [] and list(self.maintenance) == []


class Source:
    def __init__(self,case,saved,own,d,out,*,exit_dir=None,vbar_dir=None):
        self.case,self.saved,self.d,self.out = case,saved,d,Path(out)
        self.out.mkdir(parents=True,exist_ok=True)
        assert PIN == FIXED_PIN
        exit_dir = Path(exit_dir) if exit_dir is not None else entry.PARENT
        vbar_dir = Path(vbar_dir) if vbar_dir is not None else exit_dir / "xnu-entry/vbar-source"
        name = "C-v1/C.json.gz" if own else "target.json.gz"
        input_name = "C-v1/input-state.json.gz" if own else "input-state.json.gz"
        before_vbar, completed_vbar = load(vbar_dir/input_name),load(vbar_dir/name)
        # Source replay sees an empty temporary fetch receipt. The current
        # journal (possibly already containing the four new MOVKs) is retained.
        journal = d.pac_fetches
        count = len(journal)
        cpu_before,roots_before = stacks.live.cpu_frame(d.cpu),stacks.live.context.banks(d.cpu)
        pstate_before = d.cpu.reg_read(A.UC_ARM64_REG_PSTATE)
        sp1_before = d.cpu.reg_read(A.UC_ARM64_REG_SP_EL1)
        self.rebuilt = None
        d.pac_fetches = []
        replayed = []
        try:
            self.rebuilt = RebuiltSource(case,before_vbar,own,d,self.out/"own-GEXIT",exit_dir)
            self.p,self.host = self.rebuilt.p,self.rebuilt.host
            for old in completed_vbar["architecture_events"]:
                if old.get("word") != 0xD518C009:
                    continue
                assert old["known"] and old["execution"] == "original guest_vbar and sprr_update_vbar"
                readproof = _Readproof(self,old)
                answer = self.p.source.call("guest_vbar",readproof,register="VBAR_EL1",
                    value=old["operand"],spsr=before_vbar["architecture"]["PSTATE"])
                readproof.finish()
                assert answer["completed"] and answer["result"] == old["value"]
                assert answer["events"] == old["source_events"]
                assert self.rebuilt.state() == old["source_after"]
                replayed.append(dict(pc=old["pc"],word=old["word"],operand=old["operand"],
                    source_callbacks=len(answer["events"]),maintenance_readproofs=len(old["new_maintenance"])))
            assert len(replayed) == 1
            assert self.rebuilt.state() == completed_vbar["xnu_source_state"]
            assert self.rebuilt.state() == saved["xnu_source_state"]
            assert self.p.state() == saved["post_guard"]
            assert self.p.source.state()["context"] == "XNU"
            assert not d.pac_fetches
            assert stacks.live.cpu_frame(d.cpu) == cpu_before
            assert stacks.live.context.banks(d.cpu) == roots_before
            assert d.cpu.reg_read(A.UC_ARM64_REG_PSTATE) == pstate_before
            assert d.cpu.reg_read(A.UC_ARM64_REG_SP_EL1) == sp1_before
            self.backend = self.p.prior.backend
            assert self.backend.source is self.p.source
            self.initial = self.state()
            self.terminal = False
            save(self.out/"reconstruction.json",dict(actor="C"if own else"original",
                own_exit=str(exit_dir/name),own_vbar=str(vbar_dir/name),
                own_vbar_input=str(vbar_dir/input_name),VBAR_readproof=replayed,
                source_matches_own_saved_KC=True,current_CPU_frame_unchanged=True,
                current_roots_unchanged=True,current_SP_EL1_unchanged=True,
                prior_fetch_count=count,old_guest_words_reexecuted=0,
                old_CPU_maintenance_reexecuted=0,completed_source_fields_assigned=0))
        except BaseException:
            if self.rebuilt is not None:self.rebuilt.close()
            raise
        finally:
            d.pac_fetches = journal
            assert len(journal) == count

    def state(self):
        return self.rebuilt.state()

    def enter(self,pc,word,frame):
        """Return source result plus complete frame; leave CPU projection outside.

        Only newly induced original-source sysops execute, using the inherited
        maintenance provider. A pending source call may partially change its
        bank; its returned frame is diagnostic and must not be projected.
        """
        d = self.d
        before_cpu,roots = stacks.live.cpu_frame(d.cpu),stacks.live.context.banks(d.cpu)
        before_pstate = d.cpu.reg_read(A.UC_ARM64_REG_PSTATE)
        before_sp1 = d.cpu.reg_read(A.UC_ARM64_REG_SP_EL1)
        reason = None
        missing = [name for name in REQUIRED_FRAME if name not in frame]
        if missing:
            reason = dict(kind="frame",name="COMPLETE_OWN_FRAME_REQUIRED",fields=missing)
        elif self.terminal:
            reason = dict(kind="continuation",name="SOURCE_TRANSITION_ALREADY_ATTEMPTED")
        elif frame["pc"] != pc or word != WORD:
            reason = dict(kind="binding",name="KC_GENTER_PC_OR_WORD_MISMATCH")
        elif len(frame["x"]) != 31 or len(bytes.fromhex(frame["q"])) != 512:
            reason = dict(kind="frame",name="COMPLETE_GPR_SIMD_FRAME_REQUIRED")
        elif frame["pstate"] & 15 != 4:
            reason = dict(kind="context",name="FIXUPS_COMPLETE_REQUIRES_OWN_EL1T_CALLER")
        elif frame["nzcv"] != (frame["pstate"] >> 28) & 15:
            reason = dict(kind="frame",name="PSTATE_NZCV_MISMATCH")
        elif "nzcv_known" in frame and not frame["nzcv_known"]:
            reason = dict(kind="frame",name="OWN_PSTATE_FLAGS_REQUIRED")
        elif frame["x"][16] != 15 or ("known_mask"in frame and not frame["known_mask"] & (1<<16)):
            reason = dict(kind="frame",name="ACTUAL_MOVK_DISPATCH_PRODUCER_REQUIRED",register="X16")
        if reason is not None:
            return dict(completed=False,pending=reason,frame=None,events=[],source_after=self.state())
        runtime = self.saved.get("xnu_runtime_base")
        if runtime is None:
            runtime = pc-OFFSET
        assert pc == runtime+OFFSET
        pa,path = stacks.live.translate(d,pc)
        raw = d.main_reader.read(pa,4)
        assert raw == WORD.to_bytes(4,"little") == d.main_words[pc]
        banks = self.saved["cold_SP_banks"]
        if not banks["known_mask"] & 2:
            return dict(completed=False,pending=dict(kind="frame",name="OWN_SP_EL1_PRODUCER_REQUIRED"),
                        frame=None,events=[],source_after=self.state())
        assert before_sp1 == banks["sp"][1]
        abi = genter_abi(pc,word)
        source_before = copy.deepcopy(self.state())
        helpers = len(self.p.prior.maintenance_events)
        self.terminal = True
        answer = self.backend.call(Runtime(self.p.prior),spsr=frame["pstate"],elr=abi["elr"],
                                   sp_el1=before_sp1,immediate=abi["immediate"])
        result = None
        if answer["completed"]:
            changed = answer["frame"]
            assert changed["spsr"] & 15 == 5
            result = copy.deepcopy(frame)
            result.update(pc=changed["elr"],pstate=changed["spsr"],sp=changed["sp_el1"],
                          nzcv=(changed["spsr"]>>28)&15)
            sp0_known = frame.get("sp_known",self.saved.get("final_state",{}).get("sp_known",1))
            result["SP_banks"] = dict(sp=[frame["sp"],changed["sp_el1"]],known_mask=2|int(bool(sp0_known)))
            if "sp_known" in result:result["sp_known"] = 1
        assert stacks.live.cpu_frame(d.cpu) == before_cpu
        assert stacks.live.context.banks(d.cpu) == roots
        assert d.cpu.reg_read(A.UC_ARM64_REG_PSTATE) == before_pstate
        assert d.cpu.reg_read(A.UC_ARM64_REG_SP_EL1) == before_sp1
        event = dict(kind="GENTER",pc=pc,word=word,physical=pa,path=path,ABI=abi,
            completed=answer["completed"],pending=answer["pending"],frame_in=copy.deepcopy(frame),
            source_frame=answer["frame"],frame_out=result,source_events=answer["events"],
            source_before=source_before,source_after=copy.deepcopy(self.state()),
            maintenance_helpers=self.p.prior.maintenance_events[helpers:],
            input_SP_EL1=before_sp1,input_SP_EL0=frame["sp"],
            current_roots_unchanged=True,CPU_frame_projected=False,native_hardware_completion=False,
            real_SPTM_entry_executed=False,next_required=(
                "actual SPTM instruction execution from the source-returned own frame"
                if answer["completed"] else answer["pending"]))
        save(self.out/"GENTER-result.json",event)
        return dict(completed=answer["completed"],pending=answer["pending"],frame=result,
            events=answer["events"],source_after=self.state(),event=event)

    def close(self):
        self.rebuilt.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepare-only",type=Path,required=True)
    result = prepare(parser.parse_args().prepare_only)
    print("PREPARED_ORIGINAL_XNU_GENTER",result["library"],flush=True)
