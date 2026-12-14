"""Run the second DT initialization and CPU lookup on the early I/O tree branch.

The input adapter publishes each actor's own subtree delta at896A8. These
two new scopes retain that input on the actual CPU and physical RAM; their
outputs can seed the existing CPU resource/serial continuation interfaces.
"""
from __future__ import annotations

import argparse
import copy
from pathlib import Path
import struct

import sptm_entry_slot_cpu_check as cpu
from research.sptm_startup_memory.device_tree import project_template
from vnode_reference_check import compressed, load, save

dt, prior, f = cpu.dt, cpu.prior, cpu.f
OUTPUT = cpu.Q / "sptm-entry-slot-cpu/io-boot-tree"
TEMPLATE = Path(__file__).resolve().parents[3] / (
    "recovered-artifacts/firmware/DeviceTree.j717ap.im4p.payload"
)


def input_at(out, case):
    out.mkdir(parents=True, exist_ok=True)
    path = out / "input.json.gz"
    if not path.exists():
        compressed(path, case)
    assert load(path) == case, str(path)


def checkpoint(path, produce):
    if not path.exists():
        compressed(path, produce())
    return load(path)


def template_cpu(template, identity):
    _, _, nodes = project_template(template.read_bytes())
    rows = [(path, props) for path, props in nodes.items()
            if path.startswith("/device-tree/cpus/") and "reg" in props
            and int.from_bytes(props["reg"], "little") == identity]
    assert len(rows) == 1, (identity, len(rows))
    path, props = rows[0]
    return path, {key: struct.unpack("<QQ", props[key]) for key in cpu.KEYS}


def lookup_checks(case, template, target, own):
    summary = cpu.compare_state(target, own)
    result, state, base = own["result"], own["final_state"], f.base(case)
    assert result["status"] == 0 and result["stop"] == base + cpu.MAPPING
    assert result["cpu_id"] == case["pauth_mpidr"] & 0xFFFF == 0
    assert result["record"] == base + 0x9C030
    path, ranges = template_cpu(template, result["cpu_id"])
    pages = [(ranges[key][1] + 0x3FFF) >> 14 for key in cpu.KEYS]
    assert [state["x"][n] for n in (1, 20, 23)] == pages
    assert state["x"][0] == ranges[cpu.KEYS[0]][0] and state["x"][2] == 0
    writes = {address: int.from_bytes(bytes.fromhex(raw), "little")
              for kind, _, address, _, raw in own["accesses"] if kind == "w"}
    record = result["record"]
    assert writes[base + 0xA51A0] == 1
    assert writes[record + 0xDC0] == result["cpu_id"]
    for i, key in enumerate(cpu.KEYS):
        assert writes[record + 0xDD0 + i * 8] == ranges[key][0]
    summary.update(status="PASS_IO_BOOT_CPU_LOOKUP", cpu=result["cpu_id"],
                   record=hex(record), template_node=path,
                   ranges={key: list(ranges[key]) for key in cpu.KEYS}, pages=pages,
                   input_branch="software input at896A8 before second DT initialization",
                   inherited_early_tree=True,
                   next_original_entry=hex(base + cpu.MAPPING))
    return summary


def run(root, template, *, source_root=None, predecessor_root=None, include_ans=False,include_sgx=False):
    # The adapter owns only input construction. It reads each earlier actor
    # separately and preserves all already-produced bytes, including entropy.
    import sptm_io_boot_tree as tree

    if predecessor_root is None:
        case = load(cpu.SOURCE / "dt/input.json.gz")
    else:
        case = load(Path(predecessor_root) / "input.json.gz")
        case["helper_ranges"] += [[dt.ENTRY, 0x729F8]]
    info = tree.prepare(case, template, include_ans=include_ans,include_sgx=include_sgx)
    case["context_scope"] = info["branch"]
    input_at(root, case)
    save(root / "tree-input.json", info)
    branch = root / "branch"
    input_at(branch, case)
    (branch / "C-v1").mkdir(exist_ok=True)
    input_at(branch / "C-v1", case)
    target = checkpoint(branch / "target.json.gz",
                        lambda: tree.branch(case, branch, info, True,
                                            source_root=source_root,
                                            predecessor_root=predecessor_root))
    own = checkpoint(branch / "C-v1/C.json.gz",
                     lambda: tree.branch(case, branch / "C-v1", info, False,
                                         source_root=source_root,
                                         predecessor_root=predecessor_root))
    assert prior.memory_runs(target["overlays"]) == prior.memory_runs(own["overlays"])
    branch_summary = dict(status="PASS_IO_BOOT_TREE_INPUT", new_guest_words=0,
                          mutable_bytes=sum(len(b["data"]) // 2 for b in own["overlays"]),
                          actor_RAM_equal=True, original_state_imported=False,
                          native_boot_admission=False)
    save(branch / "checks.json", branch_summary)
    save(branch / "C-v1/checks.json", branch_summary)

    second = root / "dt"
    dt_case = copy.deepcopy(case)
    dt_case["context_scope"] = "early I/O tree: second DT initialization at896A8"
    input_at(second, dt_case)
    target = checkpoint(second / "target.json.gz", lambda: dt.original(dt_case, target))
    (second / "C-v1").mkdir(exist_ok=True)
    input_at(second / "C-v1", dt_case)
    dt.compare(dt_case, branch, target, second / "C-v1")
    second_summary = load(second / "C-v1/checks.json")
    save(second / "checks.json", second_summary)
    print("DT", second_summary["new_original_words"],
          second_summary["ordered_accesses"], second_summary["stop"], flush=True)

    lookup = root / "lookup"
    lookup_case = copy.deepcopy(dt_case)
    lookup_case["helper_ranges"] += [[cpu.START, 0x896B8], [0x72DFC, 0x731F0]]
    lookup_case["context_scope"] = "early I/O tree: boot CPU lookup after second DT return"
    input_at(lookup, lookup_case)
    save(lookup / "topology.json", info)
    target = checkpoint(lookup / "target.json.gz",
                        lambda: cpu.original(lookup_case, load(second / "target.json.gz")))
    co = lookup / "C-v1"
    input_at(co, lookup_case)

    def reference():
        saved = load(second / "C-v1/C.json.gz")
        return cpu.reference(lookup_case, saved, cpu.build(co),
                             cpu.restore(lookup_case, saved), cpu.START, cpu.Result())

    own = checkpoint(co / "C.json.gz", reference)
    summary = lookup_checks(lookup_case, template, target, own)
    lock = "/device-tree/chosen/lock-regs"
    receipt = load(branch / "boot-tree-input.json")
    if lock in receipt["prior_node_offsets"]:
        spans = {}
        raw = template.read_bytes()
        project_template(raw, node_spans=spans)
        start, end = spans[lock]
        offset = receipt["prior_node_offsets"][lock]
        for state in (target, own):
            reader = cpu.backing(lookup_case, state)
            try:
                data = reader.read(receipt["address"] + offset, end - start)
                assert data == raw[start:end], "lock-regs changed before CPU lookup returned"
            finally:
                reader.close()
        summary["inherited_lock_regs"] = dict(offset=offset, bytes=end - start,
                                              source_span=[start, end])
    save(co / "checks.json", summary)
    save(lookup / "checks.json", summary)
    combined = dict(status="PASS_IO_BOOT_TREE_CPU", branch=branch_summary,
                    dt=second_summary, lookup=summary,
                    native_boot_admission=False, original_state_imported=False)
    save(root / "checks.json", combined)
    print("LOOKUP", summary["instructions"], summary["accesses"], summary["stop"],
          summary["mutable_bytes"], summary["cpu"], summary["record"], flush=True)
    return combined


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    parser.add_argument("--template", type=Path, default=TEMPLATE)
    parser.add_argument("--source-root", type=Path)
    parser.add_argument("--predecessor-root", type=Path)
    parser.add_argument("--include-ans", action="store_true")
    parser.add_argument("--include-sgx", action="store_true")
    args = parser.parse_args()
    if (args.source_root is None) != (args.predecessor_root is None):
        parser.error("--source-root and --predecessor-root must be used together")
    run(args.output, args.template, source_root=args.source_root,
        predecessor_root=args.predecessor_root, include_ans=args.include_ans,include_sgx=args.include_sgx)


if __name__ == "__main__":
    main()
