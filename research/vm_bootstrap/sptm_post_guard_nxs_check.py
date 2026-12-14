"""Resume each retained pre-7534C CPU; optional explicit software nXS domain."""
from __future__ import annotations

import argparse
import copy
import ctypes as C
from pathlib import Path
import subprocess

import sptm_post_guard_check as old
from sptm_post_guard_domain import NXSBarrier, Provider
from vnode_reference_check import Action, Bus, U, compressed, load, save

stacks = old.stacks
START, END = 0x7534C, old.END
PARENT = old.PARENT / "post-guard/source"
SAVED_BITS = 0x60180000  # X20/X19/FP/LR, and no other caller known bit.
ARM_ADMISSION = dict(FEAT_XS=True, all_in_scope_obligations_complete=True,
    sources=[dict(archive="sptm-nxs-reference", sections=["B2.6.9", "D8.17.8"],
        url="https://developer.arm.com/documentation/ddi0487/md/-Part-B-The-AArch64-Application-Level-Architecture/-Chapter-B2-The-AArch64-Application-Level-Memory-Model/-B2-6-Memory-barriers/-B2-6-9-Data-Synchronization-Barrier?lang=en&rev=1")],
    requirements=["ordinary explicit/implicit memory and other maintenance complete",
        "nXS changes TLBI completion requirements only",
        "complete the preceding ordinary VMALLE1 with a separate real ordinary DSB NSH helper",
        "single PE, synchronous Normal RAM, no DMA/asynchronous observer, all obligations zero"],
    software_feature=True, HCRX_FnXS_assumed=False, native_hardware_completion=False)


def build(out):
    here = Path(__file__).resolve().parent
    library = out / "reference.so"
    command = ["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-shared",
               "-fPIC", str(here / "sptm_post_guard.c"), "-o", str(library)]
    proc = subprocess.run(command, capture_output=True, text=True)
    save(out / "build.json", dict(command=command, returncode=proc.returncode,
                                  stdout=proc.stdout, stderr=proc.stderr))
    proc.check_returncode()
    function = C.CDLL(str(library.resolve())).vm_sptm_post_guard_resume_state_at_reference
    function.argtypes = [C.POINTER(Bus), U, U, C.POINTER(stacks.serial.State), U, U,
                         C.POINTER(old.prior.prefix.old.Result), C.POINTER(stacks.serial.State)]
    return function


def reconstruct(case, parent, saved, own, d, out):
    """Rebuild logical source journals, without replaying a guest instruction."""
    filename = "C-v1/C.json.gz" if own else "target.json.gz"
    guarded = parent.parents[1]
    provider = Provider(case, load(guarded.parents[2] / filename),
                        load(guarded.parent / filename), load(guarded / filename),
                        "C" if own else "original", d, out)
    before, bank = stacks.live.cpu_frame(d.cpu), stacks.live.context.banks(d.cpu)
    replayed = []
    for event in saved["architecture_events"]:
        if event["kind"] == 13 and event["pc"] - provider.base in (0x75318, 0x7531C):
            known, value, receipt = provider.call(event["kind"], event["pc"],
                                                  event["operand"], event["word"])
            assert known and value == event["value"]
            assert receipt["source_events"] == event["source_events"]
            replayed.append(dict(pc=event["pc"], operand=event["operand"], value=value))
    assert len(replayed) == 2
    assert provider.state() == saved["post_guard"], "own pre-nXS source journal differs"
    assert provider.protection == saved["architecture"]["source_protection"]
    assert stacks.live.cpu_frame(d.cpu) == before and stacks.live.context.banks(d.cpu) == bank
    save(out / "post-guard-source-reconstruction.json", dict(
        actor="C" if own else "original", timer_writes_replayed=replayed,
        source_state_matches_own_parent=True, CPU_frame_unchanged=True, roots_unchanged=True,
        guest_prefix_words_executed=0, completed_source_fields_assigned=0))
    return provider


def saved_known(parent, own):
    """Four slot tags from the retained caller ABI, never slot value injection."""
    guarded = parent.parents[1]
    filename = "C-v1/C.json.gz" if own else "target.json.gz"
    original_entry = load(guarded / filename)
    # Original frames have raw carriers. The verified caller ABI declares
    # only the four saved-slot bits: retained callee-saved registers, X19's
    # original ADR74F94 producer, and each actor's own actual PAC-produced LR.
    # The independent C actor derives those four bits from its own caller.
    caller_mask = (original_entry["final_state"]["known_mask"] & SAVED_BITS
                   if own else SAVED_BITS)
    prefix = load(parent / filename)
    signature = next(e for e in prefix["architecture_events"]
                     if e["kind"] == 17 and e["pc"] == stacks.f.base(load(parent / "input.json.gz")) + 0x75300)
    assert signature["operand"] == stacks.f.base(load(parent / "input.json.gz")) + 0x74FAC
    mask = caller_mask | (1 << 30)  # BL74FA8 and the actual PACIBSP produced LR.
    return mask, dict(caller_entry=0x74FA4, caller_frame=str(guarded / filename),
        known_mask_declaration="own caller final known_mask, restricted to four slots" if own
            else "verified continuous SPRR/GXF caller ABI: X20/X19/FP/LR four saved-slot bits only",
        shared_ABI_saved_slot_bits=SAVED_BITS, original_X19_producer=0x74F94,
        caller_known_mask=caller_mask, saved_known_mask=mask,
        saved_registers=[20, 19, 29, 30],
        saved_register_known=[bool(mask >> n & 1) for n in (20, 19, 29, 30)],
        LR_producer=dict(pc=signature["pc"], operand=signature["operand"],
                         modifier=signature["modifier"], value=signature["value"]),
        saved_values_supplied=False, saved_values_source="own current Bus stack at real LDP")


def actor(case, parent, saved, out, own, enabled, admission, *, segment=None):
    start = START if segment is None else segment.start
    d = stacks.restore(case, saved, start)
    cpu, base = d.cpu, stacks.f.base(case)
    rows, paths, events, errors, retired = [], [], [], [], []
    provider = None
    strict = []
    try:
        if segment is None:
            provider = reconstruct(case, parent, saved, own, d, out)
            backend = NXSBarrier(d, saved, enabled=enabled, admission=admission)
            mask, tags = saved_known(parent, own)
            save(out / "resume-saved-slot-tags.json", tags)

            def control(kind, pc, operand):
                if pc == base + START:
                    return backend.call(kind, pc, operand)
                return old.control(d, provider, kind, pc, operand)
        else:
            provider = segment.restore(case, saved, own, d, out, events)
            mask = saved["saved_slot_known_mask"]
            assert not mask & ~SAVED_BITS
            control = segment.control

        if own:
            @Action
            def action(_, kind, pc, operand, value):
                try:
                    if kind in (17, 18):
                        modifier = value[0]
                        actual = old.pac(d, kind, pc, operand, modifier)
                        events.append(stacks.dt.event(d, pc, kind, operand, modifier, actual))
                        value[0] = actual
                        return 1
                    known, actual, event = control(kind, pc, operand)
                    events.append(event)
                    value[0] = actual
                    return int(known)
                except Exception as exc:
                    errors.append([hex(pc), repr(exc)])
                    return 0

            function = build(out)
            bus = stacks.live.data_bus(d, rows, paths, errors, action)
            initial = stacks.live.regions.state_from(saved["final_state"], stacks.serial.State)
            result, final = old.prior.prefix.old.Result(), stacks.serial.State()
            status = function(C.byref(bus), base, base + start, C.byref(initial), mask,
                              base + END, C.byref(result), C.byref(final))
            strict = [[status, result.stop, result.missing, result.width]] if status else []
            dump = stacks.f.main.image.vr.pl.serial
            flags = final.nzcv
            specific = dict(result=dump(result), final_state=dump(final), errors=errors,
                            original_state_imported=False)
        else:
            stacks.live.track_memory(d, rows, paths)
            while (pc := cpu.reg_read(stacks.A.UC_ARM64_REG_PC)) != base + END:
                if pc == base + 0x947D4:
                    strict = [[4, pc, pc, 0]]
                    break
                assert len(retired) < 1200 and pc in d.main_words, hex(pc)
                op, _ = d.main_decoded[pc]
                if op in ("msr", "mrs", "tlbi", "dsb", "isb"):
                    word = int.from_bytes(d.main_words[pc], "little")
                    kind = {"msr": 13, "mrs": 12, "tlbi": 14}.get(op, 11)
                    operand = cpu.reg_read(stacks.f.rid(word & 31)) if kind == 13 else word
                    known, _, event = control(kind, pc, operand)
                    events.append(event)
                    if not known:
                        strict = [[3, pc, word, 0]]
                        break
                else:
                    if op in ("pacibsp", "autibsp"):
                        kind = 17 if op == "pacibsp" else 18
                        operand = cpu.reg_read(stacks.f.rid(30))
                        modifier = cpu.reg_read(stacks.A.UC_ARM64_REG_SP)
                    cpu.emu_start(pc, 0, count=1)
                    if op in ("pacibsp", "autibsp"):
                        events.append(stacks.dt.event(d, pc, kind, operand, modifier,
                                                      cpu.reg_read(stacks.f.rid(30))))
                retired.append(pc)
            frame = stacks.live.cpu_frame(cpu)
            flags = frame["nzcv"]
            specific = dict(frame=frame, instructions=len(retired), trace=retired,
                            stop=frame["pc"], status=strict[0][0] if strict else 0)
        source_state = provider.state()
        pstate = (cpu.reg_read(stacks.A.UC_ARM64_REG_PSTATE) & 0x0FFFFFFF) | (flags << 28)
        data = stacks.snapshot(d, saved, rows, paths, events, flags)
        data["architecture"]["PSTATE"] = pstate
        assert data["architecture"]["source_protection"] == provider.protection
        extra = dict(nxs=backend.state()) if segment is None else segment.snapshot()
        data.update(**specific, **extra, strict=strict, post_guard=source_state,
                    saved_slot_known_mask=mask, actual_main=True, native_boot_admission=False,
                    old_guest_prefix_words_executed=0, continuation_complete=not bool(strict))
        return data
    finally:
        if provider is not None:
            provider.close()
        d.main_reader.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=PARENT)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--enable-nxs", action="store_true")
    parser.add_argument("--isa-admission", type=Path)
    args = parser.parse_args()
    admission = load(args.isa_admission) if args.isa_admission else (
        copy.deepcopy(ARM_ADMISSION) if args.enable_nxs else None)
    out = args.output or args.parent / "nxs-continuation"
    if not args.enable_nxs and args.output is None:
        out /= "strict"
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    if (co / "checks.json").exists():
        print("saved nXS continuation PASS", flush=True)
        return
    case = copy.deepcopy(load(args.parent / "input.json.gz"))
    case["helper_ranges"] += [[0x6B7C4, 0x6B7C8]]
    case["post_guard_nxs_domain"] = dict(enabled=args.enable_nxs, admission=admission,
        outstanding=dict(explicit_memory=0, implicit_memory=0, cache_maintenance=0,
                         TLB_maintenance=0, other_maintenance=0, applicable_features=0),
        backend="explicit single-PE synchronous Normal-RAM DSB nXS completion")
    if not (out / "input.json.gz").exists():
        compressed(out / "input.json.gz", case)
        save(out / "experiment.json", dict(
            hypothesis="each own strict pre-7534C frame continues under an explicit nXS domain",
            expected="original barrier completion receipt, actual next instructions, next missing architecture input",
            reject="old 20-word replay, nXS replacement/NOP/NSH substitution, imported CPU or RAM, all-known slot assumption",
            old_guest_prefix_words_executed=0, native_hardware_completion=False,
            nxs_enabled=args.enable_nxs, ISA_admission=admission))
    assert load(out / "input.json.gz") == case
    for own, destination, filename, directory in (
        (False, out / "target.json.gz", "target.json.gz", out),
        (True, co / "C.json.gz", "C-v1/C.json.gz", co)):
        if not destination.exists():
            compressed(destination, actor(case, args.parent, load(args.parent / filename),
                                          directory, own, args.enable_nxs, admission))
    target, independent = load(out / "target.json.gz"), load(co / "C.json.gz")
    assert not independent["errors"], independent["errors"]
    report = stacks.init.cpu.compare_state(target, independent)
    assert target["nxs"] == independent["nxs"]
    assert target["post_guard"] == independent["post_guard"]
    assert target["saved_slot_known_mask"] == independent["saved_slot_known_mask"]
    assert target["frame"]["q"] == load(args.parent / "target.json.gz")["frame"]["q"]
    if not args.enable_nxs:
        assert target["instructions"] == 0 and not target["accesses"]
        assert target["strict"] == [[3, stacks.f.base(case) + START, NXSBarrier.WORD, 0]]
    report.update(status="PASS", actual_main=True, nxs_enabled=args.enable_nxs,
                  old_guest_prefix_words_executed=0,
                  full_PSTATE=hex(target["architecture"]["PSTATE"]),
                  continuation_complete=not bool(target["strict"]))
    save(co / "checks.json", report)
    print("nXS continuation PASS", report["instructions"], report["accesses"],
          report["mutable_bytes"], report["stop"], flush=True)


if __name__ == "__main__":
    main()
