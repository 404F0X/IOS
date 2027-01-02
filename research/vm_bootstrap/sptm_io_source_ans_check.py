"""Publish the fixed ANS subtree at896A8 and retain the new downstream chain.

The physical prefix through relocation is unchanged. Only this declared
second-DT input adds ANS; later scopes consume their own new CPU and RAM.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import subprocess
import sys
import traceback

import sptm_io_boot_cpu_check as boot
from vnode_reference_check import load, save

HERE = Path(__file__).resolve().parent
ROOT = boot.cpu.Q / "sptm-entry-slot-cpu"
OUT = ROOT / "io-source-ans"
STACKS = "lookup/reservation/permissions/serial-cpu/cpu-init/stacks/all-stacks"


def stages(out, *, include_sgx=False, source_root=None):
    cpu, guarded, ranges, owner = (out / name for name in ("cpu", "guarded", "ranges", "owner"))
    cpu_inputs, guarded_inputs = [], []
    if source_root is not None:
        tree = source_root / "lock-regs-tree"
        layout = tree / "layout"
        cpu_inputs = ["--source", tree, "--tables", source_root / "lock-regs-tables",
                      "--context", source_root / "lock-regs-context",
                      "--relocate", source_root / "lock-regs-relocate"]
        guarded_inputs = ["--physical-case", tree / "input.json.gz",
                          "--physical-original", layout / "original-stages.json.gz",
                          "--physical-C", tree / "C-v1/reference.json.gz",
                          "--layout-original", layout / "target.json.gz",
                          "--layout-C", layout / "C-v1/C.json.gz"]
    yield "cpu", "sptm_io_source_cpu_check.py", [
        "--output", cpu, *cpu_inputs, "--include-ans",*(["--include-sgx"]if include_sgx else[])], cpu / STACKS / "C-v1/checks.json"
    yield "guarded", "sptm_io_source_guarded_check.py", [
        "--parent", cpu / STACKS, "--output", guarded, *guarded_inputs], guarded / "checks.json"
    yield "ranges", "sptm_io_source_ranges_check.py", [
        "--parent", guarded / "io-inventory", "--output", ranges,
        "--through", "records"], ranges / "checks.json"
    yield "sart-version", "sptm_io_source_sart_check.py", [
        "--parent", ranges / "records", "--output", owner], owner / "checks.json"
    yield "sart-finish", "sptm_io_source_sart_finish_check.py", [
        "--parent", owner / "sart-version", "--output", owner / "sart",
        "--owner-caller", owner / "publish", "--dispatch-caller", ranges / "records"
        ], owner / "sart/checks.json"
    yield "nvme-entry", "sptm_io_source_nvme_check.py", [
        "--parent", owner / "sart/dispatch", "--output", owner / "nvme"
        ], owner / "nvme/checks.json"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--include-sgx", action="store_true")
    parser.add_argument("--lock-regs-root", type=Path)
    parser.add_argument("--through", choices=("cpu", "guarded", "ranges",
        "sart-version", "sart-finish", "nvme-entry"), default="nvme-entry")
    args = parser.parse_args()
    root = args.lock_regs_root
    if root is not None and args.output is None:
        parser.error("--lock-regs-root requires a separate --output")
    out = args.output or (OUT.with_name("io-source-ans-sgx")if args.include_sgx else OUT)
    tree = root / "lock-regs-tree" if root else ROOT / "io-source-tree"
    prefix = root / "lock-regs-relocate" if root else ROOT / "io-source-relocate"
    if (out / "experiment.json").exists():
        previous = load(out / "experiment.json")
        assert Path(previous["source_tree"]).resolve() == tree.resolve()
        assert Path(previous["prefix"]).resolve() == prefix.resolve()
    out.mkdir(parents=True, exist_ok=True)
    save(out / "experiment.json", dict(
        hypothesis="ANS from fixed J717AP input survives own second DT, CPU, guarded and owner startup",
        expected="old nodes preserved and each actor retains own complete RAM and known CPU",
        reject="new input at callback, copied final state, unmatched source bank or unknown consumed input",
        source_tree=str(tree), prefix=str(prefix),
        publication_boundary="896A8", include_ans=True,include_sgx=args.include_sgx,
        native_runtime_ADT_available=False, original_prefix_words_reexecuted=0))
    reports = []
    for name, script, arguments, check in stages(out,include_sgx=args.include_sgx,source_root=root):
        command = [sys.executable, "-B", str(HERE / script), *map(str, arguments)]
        try:
            if name=="cpu" and check.exists():
                assert load(out/"cpu/tree-input.json").get("include_sgx",False)==args.include_sgx
            if not check.exists():
                with (out / (name + ".log")).open("w") as log:
                    process = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT)
                if process.returncode:
                    print((out / (name + ".log")).read_text(), flush=True)
                    raise subprocess.CalledProcessError(process.returncode, command)
            report = load(check)
            assert str(report["status"]).startswith("PASS"), report
            reports.append(dict(scope=name, check=str(check), status=report["status"]))
            print(name, report["status"], flush=True)
            if name == args.through:
                break
        except Exception:
            save(out / "failure.json", dict(scope=name, command=command,
                traceback=traceback.format_exc(), saved_targets_preserved=True))
            raise
    save(out / "checks.json", dict(status="PASS_SPTM_IO_SOURCE_ANS",
        through=args.through, reports=reports, include_ans=True,include_sgx=args.include_sgx,
        source_tree=str(tree), prefix=str(prefix),
        publication_boundary="896A8", DT_publications_after_second_init=0,
        original_prefix_words_reexecuted=0, native_boot_admission=False))


if __name__ == "__main__":
    main()
