"""Find the source-tree NVMe dependency, then preserve its real diagnostic call.

C runs first from each own retained state; original executes only the same new
scope to C's actual boundary. The inherited tree and devices receive no input
projection. Firmware-template inspection below is static provenance only.
"""
from __future__ import annotations

import argparse
import ctypes as C
from pathlib import Path
import struct
import traceback

import sptm_nvme_initialize_check as prior
from sptm_io_defaults_input import _tree as parse_runtime_tree
from sptm_entry_tables_check import walk
from research.sptm_startup_memory.device_tree import project_template
from vnode_reference_check import Bus, U, compressed, load, save

io, stacks, owner = prior.io, prior.stacks, prior.owner
ROOT = io.inventory.ROOT
PARENT = ROOT / "io-source-owner/nvme"
OUT = PARENT / "initialize"
DIAGNOSTIC, PANIC = 0x787BC, 0x94A84
WORDS = (0x30C77CE8, 0xD503201F, 0xF90003E8, 0x30C77F20, 0xD503201F, 0x940070AD)


def inspect_input(case, saved):
    reader = stacks.init.cpu.backing(case, saved)
    bank, base = saved["software_cpu_bank_after"], io.f.base(case)

    def read(va, size):
        data = []
        while size:
            n = min(size, 0x4000 - (va & 0x3FFF))
            pa, _ = walk(reader, bank["ttbr1_el1" if va >> 63 else "ttbr0_el1"], va)
            assert pa is not None, hex(va)
            data.append(reader.read(pa, n))
            va, size = va + n, size - n
        return b"".join(data)

    try:
        wrapper = int.from_bytes(read(base + 0x589A0, 8), "little")
        tree, extent = struct.unpack("<QQ", read(wrapper, 16))
        used, nodes, _, changes = parse_runtime_tree(lambda off, n: read(tree + off, n), extent)
        assert not changes
        bound_words = struct.unpack("<6I", read(base + DIAGNOSTIC, 24))
        assert bound_words == WORDS
        strings = {hex(off): read(base + off, 120).split(b"\0", 1)[0].decode()
                   for off in (0x7759, 0x7786, 0x77A9, 0x77AD)}
        return dict(wrapper=wrapper, tree=tree, extent=extent, used_bytes=used,
            arm_io_present="/device-tree/arm-io" in nodes,
            ans_present="/device-tree/arm-io/ans" in nodes,
            arm_io_children=[name for name in nodes if name.startswith("/device-tree/arm-io/")],
            code_words=[hex(word) for word in bound_words], strings=strings,
            source="own current root and saved RAM", DT_publications=0)
    finally:
        reader.close()


def template_provenance(runtime):
    spans = {}
    _, changes, nodes = project_template(io.TEMPLATE.read_bytes(), node_spans=spans)
    name = "/device-tree/arm-io/ans"
    lo, hi = spans[name]
    return dict(template=str(io.TEMPLATE), node=name, projected_span=[lo, hi], subtree_bytes=hi-lo,
        node_properties={key: len(value) for key, value in nodes[name].items()},
        subtree_nodes=[path for path in nodes if path == name or path.startswith(name + "/")],
        property_length_markers=[row for row in changes if lo <= row["offset"] < hi],
        fits_unchanged_wrapper=runtime["used_bytes"] + hi-lo <= runtime["extent"],
        unused_wrapper_bytes=runtime["extent"]-runtime["used_bytes"],
        targeted_future_input="insert only ans subtree under existing arm-io; increment its child count and move trailing ADT bytes",
        data_imported_into_live_RAM=False, startup_presence_claimed=False)


def carry(saved, data, bank):
    assert saved["actual_main"] and saved["inherited_ADT"]
    assert not saved["explicit_defaults_input_at_8A004"] and "isolated_template" not in saved
    data = prior.previous.dispatch.carry(saved, data, bank)
    data.update(continuation_complete=False, source_NVMe_diagnostic=True, DT_publications=0)
    return data


def reference(case, saved, out, start, diagnostic):
    if diagnostic:
        modules = ("nvme_source_diagnostic",)
        name = "vm_sptm_nvme_source_diagnostic_reference"
    else:
        modules = ("nvme_initialize", "io_owner_first", "io_ranges", "debug_header", "sart_translate")
        name = "vm_sptm_nvme_initialize_reference"
    fn = getattr(io.inventory.build(out, modules), name)
    state = C.POINTER(stacks.serial.State)
    result_type = prior.previous.dispatch.prior.parse.Result
    common = [state, C.POINTER(result_type), state]
    fn.argtypes = [C.POINTER(Bus), U, *([U] if diagnostic else []), *common]
    fn.restype = C.c_int

    def call(bus, base, entry, initial, boundary, result, final):
        if diagnostic:
            return fn(bus, base, entry, initial, result, final)
        return fn(bus, base, initial, result, final)

    bank = owner.GuardedReads(saved)
    data = stacks.reference(case, saved, start, 0, call, result_type=result_type,
        register_read=bank.read, pointer_action=io.pointer_action)
    return carry(saved, data, bank)


def stage(case, parent, out, start, diagnostic=False):
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    ip = out / "input.json.gz"
    if not ip.exists():
        compressed(ip, case)
    assert load(ip) == case
    cp, tp = co / "C.json.gz", out / "target.json.gz"
    if not cp.exists():
        saved = load(parent / "C-v1/C.json.gz")
        assert saved["result"]["stop"] == io.f.base(case) + start
        compressed(co / "input-state.json.gz", saved)
        compressed(cp, reference(case, saved, co, start, diagnostic))
    own = load(cp)
    result = own["result"]
    assert not own["errors"], own["errors"][:3]
    assert result["status"] == 4, result
    # The original is given only an explicit boundary, never C RAM/registers.
    end = result["stop"] - io.f.base(case)
    if not tp.exists():
        saved = load(parent / "target.json.gz")
        assert saved["stop"] == io.f.base(case) + start
        (out / "original").mkdir(exist_ok=True)
        compressed(out / "original/input-state.json.gz", saved)
        bank = owner.GuardedReads(saved)
        target = io.original(case, saved, start, end, register_read=bank.read)
        target.update(status=4, strict=[[4, target["stop"], target["stop"], 0]],
            boundary_reason="unimplemented C instruction" if not diagnostic else "actual pending diagnostic callee")
        compressed(tp, carry(saved, target, bank))
    target = load(tp)
    report = stacks.init.cpu.compare_state(target, own)
    for key in ("post_guard", "guarded_slots", "control_slots", "source_pin"):
        assert target[key] == own[key], key
    report.update(status="PASS", actual_main=True, inherited_ADT=True,
        explicit_defaults_input_at_8A004=False, DT_publications=0,
        original_prefix_words_reexecuted=0, SIMD_comparison=False)
    save(co / "checks.json", report)
    print("diagnostic" if diagnostic else "strict-prefix", report["instructions"],
        report["accesses"], report["stop"], flush=True)
    return target, own, report


def run(parent=PARENT, out=OUT):
    parent, out = Path(parent), Path(out)
    out.mkdir(parents=True, exist_ok=True)
    case = load(parent / "input.json.gz")
    case["helper_ranges"] += [[0x78338, 0x788A8]]
    case["context_scope"] = "same source NVMe initialization and actual first missing DT predecessor"
    receipts = {}
    for own, filename in ((False, "target.json.gz"), (True, "C-v1/C.json.gz")):
        receipts[own] = inspect_input(case, load(parent / filename))
    assert receipts[False] == receipts[True]
    runtime = receipts[False]
    save(out / "runtime-input.json", runtime)
    save(out / "template-provenance.json", template_provenance(runtime))
    save(out / "experiment.json", dict(
        hypothesis="same-tree NVMe callback first encounters an absent own DT predecessor",
        expected="C reveals its actual boundary; original agrees on CPU/RAM/accesses and real diagnostic arguments",
        reject="whole-template replacement, successful device/service stub, imported target registers",
        parent=str(parent), DT_publications=0, original_prefix_words_reexecuted=0))
    prefix = out / "strict-prefix"
    target, own, first = stage(case, parent, prefix, prior.START)
    assert runtime["arm_io_present"] and not runtime["ans_present"]
    assert own["result"]["stop"] == io.f.base(case) + DIAGNOSTIC, own["result"]
    target, own, final = stage(case, prefix, out, DIAGNOSTIC, True)
    result, frame, base = own["result"], target["frame"], io.f.base(case)
    pending = result["pending"]
    assert (pending["pc"], pending["target"], pending["return_pc"], pending["defined_argument_mask"]) == (
        base + 0x787D0, base + PANIC, base + 0x787D4, 1)
    assert frame["x"][0] == pending["arguments"][0] == base + 0x77AD
    assert target["accesses"] == [["w", base + 0x787C4, frame["sp"], 8, (base+0x7759).to_bytes(8,"little").hex()]]
    summary = dict(status="PASS_SPTM_IO_SOURCE_NVME_MISSING_ANS", reports=[first, final],
        original_words=first["instructions"]+final["instructions"],
        accesses=first["accesses"]+final["accesses"], stop=final["stop"],
        mutable_bytes=final["mutable_bytes"], known_mask=final["known_mask"],
        first_unimplemented_PC=hex(base + DIAGNOSTIC), first_missing_predecessor="/arm-io/ans",
        diagnostic_call=hex(base + 0x787D0), diagnostic_target=hex(base + PANIC),
        diagnostic_format=runtime["strings"]["0x77ad"],
        inherited_ADT=True, DT_publications=0, original_prefix_words_reexecuted=0,
        next_interface=dict(parent=str(out), case=str(out / "input.json.gz"),
            original=str(out / "target.json.gz"), independent_C=str(out / "C-v1/C.json.gz")))
    save(out / "checks.json", summary)
    print(summary["status"], summary["original_words"], summary["accesses"], summary["stop"], flush=True)
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=PARENT)
    parser.add_argument("--output", type=Path, default=OUT)
    args = parser.parse_args()
    try:
        run(args.parent, args.output)
    except Exception:
        args.output.mkdir(parents=True, exist_ok=True)
        save(args.output / "failure.json", dict(traceback=traceback.format_exc(), saved_targets_preserved=True))
        raise


if __name__ == "__main__":
    main()
