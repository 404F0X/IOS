"""Continue the new source-tree layout through root installation and CPU lookup.

Each existing checker receives explicit new parents. Existing passing scopes
are read without executing their guest or C continuation again.
"""
import argparse
from pathlib import Path
import subprocess
import sys

import sptm_io_boot_cpu_check as boot_cpu
from vnode_reference_check import load, save

Q = boot_cpu.cpu.Q
HERE = Path(__file__).resolve().parent


def command(script, *arguments):
    subprocess.run([sys.executable, str(HERE / script), *map(str, arguments)], check=True)


def after_stacks(root, stacks):
    from sptm_io_source_ranges_check import actor_path, inherited_input

    case = load(root / "input.json.gz")
    original = inherited_input(case, load(actor_path(stacks, False)))
    independent = inherited_input(case, load(actor_path(stacks, True)))
    assert original == independent
    save(root / "after-stacks-adt.json", original)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tables", type=Path, default=Q / "sptm-entry-slot-cpu/io-source-tables")
    parser.add_argument("--source", type=Path, default=Q / "sptm-entry-slot-cpu/io-source-tree")
    parser.add_argument("--context", type=Path, default=Q / "sptm-entry-slot-cpu/io-source-context")
    parser.add_argument("--relocate", type=Path, default=Q / "sptm-entry-slot-cpu/io-source-relocate")
    parser.add_argument("--output", type=Path, default=Q / "sptm-entry-slot-cpu/io-source-cpu")
    parser.add_argument("--include-ans", action="store_true")
    parser.add_argument("--include-sgx", action="store_true")
    parser.add_argument("--stop-after",
                        choices=("regions", "context", "relocate", "cpu", "resources", "init", "stacks"),
                        default="stacks")
    args = parser.parse_args()
    assert load(args.tables / "C-v1/checks.json")["status"] == "PASS_PHYSICAL_SLOT_TABLES"
    ordered = args.tables / "regions"
    if not (ordered / "C-v1/ordering/checks.json").exists():
        command("sptm_entry_slot_regions.py", "--root", args.tables)
    if args.stop_after == "regions":
        return
    if not (args.context / "C-v1/checks.json").exists():
        args.context.mkdir(parents=True, exist_ok=True)
        command("sptm_entry_slot_context.py", "--root", args.tables, "--output", args.context)
    if args.stop_after == "context":
        return
    if not (args.relocate / "C-v1/checks.json").exists():
        command("sptm_entry_slot_relocate_check.py", "--prior", args.context,
                "--order", ordered, "--output", args.relocate)
    if args.stop_after == "relocate":
        return
    if not (args.output / "checks.json").exists():
        boot_cpu.run(args.output, boot_cpu.TEMPLATE, source_root=args.source,
                     predecessor_root=args.relocate, include_ans=args.include_ans,include_sgx=args.include_sgx)
    summary = load(args.output / "checks.json")
    assert summary["status"] == "PASS_IO_BOOT_TREE_CPU"
    assert load(args.output / "tree-input.json").get("include_ans", False) == args.include_ans
    assert load(args.output / "tree-input.json").get("include_sgx", False) == args.include_sgx
    save(args.output / "source-parents.json", dict(
        source=str(args.source), tables=str(args.tables), context=str(args.context),
        relocated=str(args.relocate), all_parents_explicit=True,
        include_ans=args.include_ans,include_sgx=args.include_sgx,
        new_source_properties_inherited=True, target_state_imported=False,
        native_boot_admission=False))
    print(summary["status"], summary["lookup"]["stop"], flush=True)
    if args.stop_after == "cpu":
        return
    lookup = args.output / "lookup"
    permissions = lookup / "reservation/permissions"
    if not (permissions / "C-v2/checks.json").exists():
        command("sptm_entry_slot_cpu_map_check.py", "--root", lookup,
                "--lookup-reference", "C-v1")
    serial = permissions / "serial-cpu"
    if not (serial / "checks-C-v2.json").exists():
        command("sptm_entry_slot_cpu_permissions_serial_check.py", "--parent", permissions)
    if args.stop_after == "resources":
        return
    initialized = serial / "cpu-init"
    if not (initialized / "C-v1/checks.json").exists():
        command("sptm_entry_slot_cpu_init_check.py", "--parent", serial / "cpu-resource-return")
    if args.stop_after == "init":
        return
    if not (initialized / "stacks/all-stacks/C-v1/checks.json").exists():
        command("sptm_entry_slot_cpu_stacks_check.py", "--parent", initialized)
    if "inherited_lock_regs" in summary["lookup"] and not (args.output / "after-stacks-adt.json").exists():
        after_stacks(args.output, initialized / "stacks/all-stacks")


if __name__ == "__main__":
    main()
