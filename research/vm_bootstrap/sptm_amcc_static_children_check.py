"""Exercise the four static J717AP child lookups as isolated parser calls."""
from __future__ import annotations

import argparse
import copy
import ctypes as C
from pathlib import Path

import sptm_io_lock_regs_lookup_check as lookup
from vnode_reference_check import Bus, U, compressed, load, save

setup, stacks, f = lookup.setup, lookup.stacks, lookup.f
ENTRY = 0x78EE0
AMCC = lookup.source.LOCK + "/amcc"


class RecordServices(C.Structure):
    _fields_ = [(name, setup.Service) for name in ("lookup", "property", "register_record", "format")]


def build(out):
    lib = setup.io.inventory.build(out, ("amcc_register_records", "io_ranges", "debug_header"))
    services = RecordServices()
    services.lookup = C.cast(lib.vm_sptm_io_lookup_state_reference, setup.Service)
    services.property = C.cast(lib.vm_sptm_io_property_state_reference, setup.Service)
    fn = lib.vm_sptm_amcc_ctrr_record_with_services_reference
    fn.argtypes = [C.POINTER(Bus), U, C.POINTER(setup.State), C.POINTER(RecordServices),
                   C.POINTER(setup.Result), C.POINTER(setup.State)]
    fn.restype = C.c_int

    def run(bus, base, entry, initial, ret, result, final):
        return fn(bus, base, initial, C.byref(services), result, final)

    return run


def first_tree(case, prior, actor):
    saved = lookup.recipient(case, prior, actor)
    address = case["publication"]["adt_layout"]["address"]
    reader = stacks.init.cpu.backing(case, saved)
    try:
        size = load(prior / "checks.json")["published_properties"]["bytes"]
        raw = reader.read(address, size)
        nodes, spans, _ = lookup.source.parse(raw)
        fields = case["fields"]
        root = address + fields["virt_base"] - fields["phys_base"]
        parent = root + spans[AMCC][0]
        # Check the serialized node position against this actor's earlier
        # lookup result, without taking CPU or RAM from that diagnostic.
        if actor == "original":
            observed = load(prior / "lookup/target.json.gz")["frame"]
        else:
            observed = load(prior / "lookup/C-v1/C.json.gz")["final_state"]
            assert observed["known_mask"] & (1 << 20)
        assert observed["x"][20] == parent
        children = {}
        for letter in "abcd":
            name = "amcc-ctrr-" + letter
            path = AMCC + "/" + name
            assert "page-size-shift" not in nodes[path]
            children[name] = root + spans[path][0]
        return saved, parent, children
    finally:
        reader.close()


def invocation(case, tree, index):
    saved, parent, children = tree
    saved = copy.deepcopy(saved)
    frame = saved.get("frame", saved.get("final_state"))
    base = f.base(case)
    name = "amcc-ctrr-" + "abcd"[index]
    literal = base + 0x7CF6 + 12 * index
    record = base + 0xA5254 + 64 * index
    call = base + 0x78B88 + 20 * index
    frame["x"][:3] = [parent, record, literal]
    frame["x"][30] = call + 4
    saved["stop"] = base + ENTRY
    if "known_mask" in frame:
        frame["known_mask"] |= 7 | (1 << 30)
    else:
        frame["pc"] = saved["stop"]
    saved["parser_abi"] = dict(name=name, parent=parent, child=children[name], record=record,
                               literal=literal, declared_return=call + 4, actual_caller_run=False)
    return saved


def check_one(case, original, independent, out, run):
    assert original["parser_abi"] == independent["parser_abi"]
    abi = original["parser_abi"]
    base = f.base(case)
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    for folder, state in ((out, original), (co, independent)):
        path = folder / "input-state.json.gz"
        if not path.exists():
            compressed(path, state)
        assert load(path) == state
    tp = out / "target.json.gz"
    if not tp.exists():
        target = stacks.original(case, original, ENTRY, lookup.DIAGNOSTIC)
        target.update(actual_main=False, function_ABI=True, status=4,
                      strict=[[4, target["stop"], target["stop"], 0]])
        compressed(tp, target)
    target = load(tp)
    sites = [event["pc"] - base for event in target["fetches"]]
    assert sites[-1] == 0x7904C and sites.index(0x78F14) < sites.index(0x78F4C)
    assert target["frame"]["x"][20] == abi["child"]
    assert target["frame"]["x"][21] == base + 0x7DF3
    assert target["frame"]["x"][30] == base + 0x79050
    for mode, _, address, width, _ in target["accesses"]:
        if mode == "w":
            assert address + width <= abi["record"] or address >= abi["record"] + 64
    cp = co / "C.json.gz"
    if not cp.exists():
        compressed(cp, stacks.reference(case, independent, ENTRY, 0, run, result_type=setup.Result))
    own = load(cp)
    assert not own["errors"], own["errors"]
    assert own["result"]["pending"]["pc"] == base + 0x7904C
    report = stacks.init.cpu.compare_state(target, own)
    report.update(status="PASS_STATIC_AMCC_CHILD", function_ABI=True, actual_main=False,
                  input=abi, missing_property="page-size-shift", record_writes=0)
    save(co / "checks.json", report)
    print(abi["name"], report["instructions"], report["accesses"], report["architecture_events"])
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prior", type=Path, default=lookup.source.OUT)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    prior = args.prior.resolve()
    out = args.output or prior.parent / "lock-regs-children"
    out.mkdir(parents=True, exist_ok=True)
    assert load(prior / "lookup/checks.json")["status"] == "PASS_STATIC_AMCC_PROPERTY_BOUNDARY"
    case = load(prior / "input.json.gz")
    case["helper_ranges"].append([ENTRY, 0x7906C])
    case.update(actual_same_main=False, context_scope="isolated static AMCC child lookups")
    path = out / "input.json.gz"
    if not path.exists():
        compressed(path, case)
    assert load(path) == case
    raw = Path("../recovered-artifacts/firmware/sptm.t8132.release.im4p.payload").read_bytes()
    assert raw[0x3DF3:].split(b"\0", 1)[0] == b"page-size-shift"
    original = first_tree(case, prior, "original")
    independent = first_tree(case, prior, "C")
    run = build(out)
    reports = []
    for index, name in enumerate(original[2]):
        start = 0x3CF6 + 12 * index
        assert raw[start:start+12] == name.encode() + b"\0"
        reports.append(check_one(case, invocation(case, original, index),
                                 invocation(case, independent, index), out / name, run))
    totals = {key: sum(row[key] for row in reports)
              for key in ("instructions", "accesses", "architecture_events")}
    save(out / "checks.json", dict(status="PASS_STATIC_AMCC_CHILDREN", prior=str(prior),
         reports=reports, totals=totals, actual_main=False, native_boot_admission=False))
    print(totals)


if __name__ == "__main__":
    main()
