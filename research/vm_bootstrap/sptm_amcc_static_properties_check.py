"""Compare required and optional property-name construction on the static ADT."""
from __future__ import annotations

import argparse
import copy
import ctypes as C
from pathlib import Path

import sptm_amcc_static_children_check as children
import sptm_format_decimal_check as formatter
from vnode_reference_check import Bus, U, compressed, load, save

setup, stacks, f = children.setup, children.stacks, children.f
ENTRY = 0x78CE4


def build(out):
    lib = setup.io.inventory.build(out, ("amcc_register_records", "io_ranges", "debug_header",
                                          "format_decimal", "main_bootargs"))
    services = children.RecordServices()
    services.property = C.cast(lib.vm_sptm_io_property_state_reference, setup.Service)
    services.format = C.cast(lib.vm_sptm_format_decimal_reference, setup.Service)
    fn = lib.vm_sptm_register_record_with_services_reference
    fn.argtypes = [C.POINTER(Bus), U, C.POINTER(setup.State), C.POINTER(children.RecordServices),
                   C.POINTER(setup.Result), C.POINTER(setup.State)]
    fn.restype = C.c_int

    def run(bus, base, entry, initial, ret, result, final):
        return fn(bus, base, initial, C.byref(services), result, final)

    return run


def invocation(case, tree, required):
    saved, parent, nodes = tree
    saved = copy.deepcopy(saved)
    state = saved.get("frame", saved.get("final_state"))
    base = f.base(case)
    if required:
        node, record, literal, ret = parent, 0xA5248, 0x7CE9, 0x78B78
    else:
        node, record, literal, ret = nodes["amcc-ctrr-a"], 0xA5270, 0x7E20, 0x78FE4
    state["x"][:5] = [node, base + record, base + literal, int(required), 1]
    state["x"][30] = base + ret
    saved["stop"] = base + ENTRY
    if "known_mask" in state:
        state["known_mask"] |= 31 | (1 << 30)
    else:
        state["pc"] = saved["stop"]
    saved["parser_abi"] = dict(node=node, record=base + record, literal=base + literal,
                               required=required, return_offset=ret, actual_caller_run=False)
    return saved


def check_name(case, saved, result, name):
    entry = saved.get("frame", saved.get("final_state"))
    address = entry["sp"] - 0xA0 + 0x30
    reader = stacks.init.cpu.backing(case, result)
    try:
        pa, _ = f.mmu.tables.walk(reader, result["software_cpu_bank_after"]["ttbr1_el1"], address)
        assert reader.read(pa, len(name) + 1) == name.encode() + b"\0"
    finally:
        reader.close()
    record = saved["parser_abi"]["record"]
    for mode, _, va, width, _ in result["accesses"]:
        if mode == "w":
            assert va + width <= record or va >= record + 12


def execute(case, out, original, independent, name, run):
    abi = original["parser_abi"]
    assert abi == independent["parser_abi"]
    stop = children.lookup.DIAGNOSTIC if abi["required"] else abi["return_offset"]
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    for folder, state in ((out, original), (co, independent)):
        path = folder / "input-state.json.gz"
        if not path.exists():
            compressed(path, state)
        assert load(path) == state
    tp = out / "target.json.gz"
    if not tp.exists():
        data = stacks.original(case, original, ENTRY, stop)
        data.update(actual_main=False, function_ABI=True)
        if abi["required"]:
            data.update(status=4, strict=[[4, data["stop"], data["stop"], 0]])
        compressed(tp, data)
    target = load(tp)
    sites = [event["pc"] - f.base(case) for event in target["fetches"]]
    assert sites.index(0x79098) < sites.index(0x790A4) < sites.index(0x78D64)
    assert sites[-1] == (0x78EDC if abi["required"] else 0x78E78)
    check_name(case, original, target, name)
    print(name, len(sites), len(target["accesses"]), hex(sites[-1]), flush=True)
    if run is None:
        return
    cp = co / "C.json.gz"
    if not cp.exists():
        data = stacks.reference(case, independent, ENTRY, stop, run, result_type=setup.Result)
        if data["errors"] or data["result"]["stop"] != target["stop"]:
            compressed(co / "incomplete.json.gz", data)
            raise AssertionError((data["errors"], data["result"]))
        compressed(cp, data)
    own = load(cp)
    report = stacks.init.cpu.compare_state(target, own)
    check_name(case, independent, own, name)
    assert own["result"]["returned"] == int(not abi["required"])
    if not abi["required"]:
        assert own["final_state"]["sp"] == independent["final_state"]["sp"]
    report.update(status="PASS_AMCC_STATIC_PROPERTY", name=name, input=abi,
                  function_ABI=True, actual_main=False, record_writes=0)
    save(co / "checks.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prior", type=Path, default=children.lookup.source.OUT)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--targets-only", action="store_true")
    args = parser.parse_args()
    prior = args.prior.resolve()
    out = args.output or prior.parent / "lock-regs-properties"
    out.mkdir(parents=True, exist_ok=True)
    case = load(prior / "input.json.gz")
    case.update(actual_same_main=False, context_scope="isolated AMCC property name parsing")
    ranges = [(ENTRY, 0x78EE0), (0x7906C, 0x790A8), *formatter.RANGES]
    case["helper_ranges"].extend([list(span) for span in sorted(set(ranges))])
    path = out / "input.json.gz"
    if not path.exists():
        compressed(path, case)
    assert load(path) == case
    original = children.first_tree(case, prior, "original")
    independent = children.first_tree(case, prior, "C")
    run = None if args.targets_only else build(out)
    reports = []
    for required, prefix in ((True, "cache-status"), (False, "enable")):
        reports.append(execute(case, out / prefix, invocation(case, original, required),
                               invocation(case, independent, required), prefix + "-reg-offset", run))
    if run is not None:
        save(out / "checks.json", dict(status="PASS_AMCC_STATIC_PROPERTIES", reports=reports,
             prior=str(prior), actual_main=False, native_boot_admission=False))


if __name__ == "__main__":
    main()
