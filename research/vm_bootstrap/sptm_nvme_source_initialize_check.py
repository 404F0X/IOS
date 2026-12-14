"""Continue the896A8 ANS source branch to its real eight-page queue request.

Each actor consumes its own new8E56C parent. C first discovers the actual
boundary; original runs only that new scope. No formatter fixture, old caller
tags, DT replacement, queue allocation or device result enters this runner.
"""
from __future__ import annotations

import argparse
import ctypes as C
from pathlib import Path
import traceback

import sptm_nvme_initialize_check as prior
from vnode_reference_check import Action, Bus, U, compressed, load, save

io, stacks, owner = prior.io, prior.stacks, prior.owner
ROOT = io.inventory.ROOT
PARENT = ROOT / "io-source-ans/owner/nvme"
START, QUEUE, END = 0x8E56C, 0x785D0, 0x87334
UNITS = ("nvme_source_initialize", "nvme_initialize", "nvme_resume",
         "io_owner_first", "io_owner", "io_ranges", "debug_header", "sart_translate")
RESULT = prior.previous.dispatch.prior.parse.Result


def carry(saved, data, bank):
    assert saved["actual_main"] and saved["inherited_ADT"]
    assert not saved["explicit_defaults_input_at_8A004"] and "isolated_template" not in saved
    data = prior.previous.dispatch.carry(saved, data, bank)
    data.update(continuation_complete=False, source_ANS_NVMe=True, DT_publications=0)
    return data


def reference(case, saved, out, start):
    fn = io.inventory.build(out, UNITS).vm_sptm_nvme_source_initialize_reference
    state = C.POINTER(stacks.serial.State)
    fn.argtypes = [C.POINTER(Bus), U, U, state, C.POINTER(RESULT), state]
    fn.restype = C.c_int

    def call(bus, base, entry, initial, boundary, result, final):
        upstream = C.cast(bus, C.POINTER(Bus)).contents

        @Action
        def action(opaque, kind, pc, operand, value):
            if start == QUEUE and kind == 17 and pc == base + 0x8D674:
                live = C.cast(final, state).contents
                assert live.x[30] == operand == base + 0x78654
                assert live.sp_known and live.sp == value[0]
                save(out / "queue-call-entry-tags.json", dict(entry=hex(pc),
                    known_mask=live.known_mask, LR_producer=hex(base + 0x78650),
                    capture="own C live input at actual8D674 PACIBSP callback",
                    original_state_imported=False, saved_values_imported=False))
            return upstream.action(opaque, kind, pc, operand, value)

        child_bus = Bus(upstream.opaque, upstream.read, upstream.physical, upstream.write, action)
        return fn(C.byref(child_bus), base, entry, initial, result, final)

    bank = owner.GuardedReads(saved)
    data = stacks.reference(case, saved, start, 0, call, result_type=RESULT,
        register_read=bank.read, pointer_action=io.pointer_action)
    return carry(saved, data, bank)


def stage(previous, out, start):
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    case = load(previous / "input.json.gz")
    for span in ([0x78338, 0x788B4], [0x78574, 0x78654]):
        if span not in case["helper_ranges"]:
            case["helper_ranges"].append(span)
    case["context_scope"] = "source ANS NVMe " + ("queue request" if start == QUEUE else "initialization prefix")
    ip = out / "input.json.gz"
    if not ip.exists():
        compressed(ip, case)
    assert load(ip) == case
    cp, tp = co / "C.json.gz", out / "target.json.gz"
    if not cp.exists():
        saved = load(previous / "C-v1/C.json.gz")
        assert saved["result"]["stop"] == io.f.base(case) + start
        compressed(co / "input-state.json.gz", saved)
        compressed(cp, reference(case, saved, co, start))
    own = load(cp)
    assert not own["errors"], own["errors"][:3]
    result = own["result"]
    assert result["status"] == 4, result
    boundary = result["stop"]
    if not tp.exists():
        saved = load(previous / "target.json.gz")
        assert saved["stop"] == io.f.base(case) + start
        (out / "original").mkdir(exist_ok=True)
        compressed(out / "original/input-state.json.gz", saved)
        bank = owner.GuardedReads(saved)
        data = io.original(case, saved, start, boundary - io.f.base(case), register_read=bank.read)
        data.update(status=4, strict=[[4, boundary, boundary, 0]],
            boundary_reason="explicit scope at C's actual unimplemented instruction or pending callee")
        compressed(tp, carry(saved, data, bank))
    target = load(tp)
    report = stacks.init.cpu.compare_state(target, own)
    for key in ("post_guard", "guarded_slots", "control_slots", "source_pin"):
        assert target[key] == own[key], key
    report.update(status="PASS", actual_main=True, inherited_ADT=True,
        explicit_defaults_input_at_8A004=False, DT_publications=0,
        original_prefix_words_reexecuted=0, SIMD_comparison=False)
    if start == QUEUE and boundary == io.f.base(case) + END:
        base, pending = io.f.base(case), result["pending"]
        assert (pending["pc"], pending["return_pc"], pending["defined_argument_mask"]) == (
            base + 0x8D6C8, base + 0x8D6CC, 7)
        assert pending["arguments"][:3] == own["final_state"]["x"][:3] == target["frame"]["x"][:3] == [10, 8, 2]
        assert own["final_state"]["x"][30] == base + 0x8D6CC
        assert (co / "queue-call-entry-tags.json").is_file()
        event, = [event for event in target["architecture_events"]
                  if event["kind"] == 17 and event["pc"] == base + 0x8D674]
        save(out / "original/queue-call-entry.json", dict(event,
            origin="own actual8D674 PACIBSP", C_register_values_imported=False))
        writes = [(pc-base, va, int.from_bytes(bytes.fromhex(raw), "little"))
                  for mode, pc, va, _, raw in own["accesses"] if mode == "w"]
        record, = [va-0x10 for pc, va, value in writes if pc == 0x785D4 and value == 64]
        assert (0x785EC, record+0x14, 0x11) in writes
        assert [(va, value) for pc, va, value in writes if pc == 0x78608] == [
            (record+0x1A+i, 0) for i in range(64)]
        report.update(record=hex(record), queue_entries=64, allocation_kind=10,
            requested_pages=8, pool=2, allocator_executed=False,
            formatter_executed=False, saved_known_source=str(co / "queue-call-entry-tags.json"))
    save(co / "checks.json", report)
    print("queue-request" if start == QUEUE else "prefix", report["instructions"],
        report["accesses"], report["stop"], flush=True)
    return case, target, own, report


def run(parent=PARENT, out=None):
    parent = Path(parent)
    out = Path(out) if out is not None else parent / "initialize"
    required = [parent / name for name in ("input.json.gz", "target.json.gz", "C-v1/C.json.gz")]
    missing = [str(path) for path in required if not path.is_file()]
    if missing:
        raise FileNotFoundError("new ANS parent not ready: " + "; ".join(missing))
    out.mkdir(parents=True, exist_ok=True)
    save(out / "experiment.json", dict(parent=str(parent),
        hypothesis="ANS published at896A8 reaches the actual no-carveout queue request",
        expected="own NVMe frame reaches785D0, then live8D674 requests(0A,8,2)",
        reject="formatter result, old template state/tags, replacement tree or hardware success",
        DT_publications=0, original_prefix_words_reexecuted=0))
    reports = []
    previous = parent
    for name, start, expected in (("prefix", START, QUEUE), ("queue-request", QUEUE, END)):
        folder = out / name
        case, target, own, report = stage(previous, folder, start)
        reports.append(dict(scope=name, **report))
        previous = folder
        if own["result"]["stop"] != io.f.base(case) + expected:
            break
    complete = len(reports) == 2 and own["result"]["stop"] == io.f.base(case) + END
    summary = dict(status="PASS_SPTM_NVME_SOURCE_QUEUE_REQUEST" if complete else "PASS_SPTM_NVME_SOURCE_OTHER_BOUNDARY",
        reports=reports, original_words=sum(row["instructions"] for row in reports),
        accesses=sum(row["accesses"] for row in reports), stop=reports[-1]["stop"],
        mutable_bytes=reports[-1]["mutable_bytes"], known_mask=reports[-1]["known_mask"],
        queue_request_pending=complete, formatter_executed=False, DT_publications=0,
        original_prefix_words_reexecuted=0,
        next_interface=dict(parent=str(previous), case=str(previous / "input.json.gz"),
            original=str(previous / "target.json.gz"), independent_C=str(previous / "C-v1/C.json.gz"),
            queue_call_tags=str(previous / "C-v1/queue-call-entry-tags.json") if complete else None))
    save(out / "checks.json", summary)
    print(summary["status"], summary["original_words"], summary["accesses"], summary["stop"], flush=True)
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=PARENT)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        run(args.parent, args.output)
    except Exception:
        out = args.output or args.parent / "initialize"
        out.mkdir(parents=True, exist_ok=True)
        save(out / "failure.json", dict(traceback=traceback.format_exc(), saved_targets_preserved=True))
        raise


if __name__ == "__main__":
    main()
