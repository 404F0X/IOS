"""Finish the inherited source-tree SART callback and owner return8A3F8.

All six existing live-state CLIs receive explicit new parents and caller-tag
producers. Their own saved targets survive any C-side or comparison failure.
No isolated-template input, earlier producer or NVMe continuation executes.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys
import traceback

import sptm_io_owner_check as owner
from vnode_reference_check import load, save

HERE = Path(__file__).resolve().parent
ROOT = owner.io.inventory.ROOT
PARENT = ROOT / "io-source-owner/sart-version"
OUT = ROOT / "io-source-owner/sart"


def commands(parent, out, owner_caller, dispatch_caller):
    yield "reg", "sptm_sart_parse_check.py", [
        "--parent", parent, "--output", out / "reg",
        "--source-reference", "C-v1", "--reference-name", "C-v1"]
    yield "translate", "sptm_sart_translate_check.py", [
        "--parent", out / "reg", "--output", out / "translate", "--source-reference", "C-v1"]
    yield "map-request", "sptm_sart_parse_check.py", [
        "--parent", out / "translate", "--output", out / "map-request", "--after-translation",
        "--source-reference", "C-v1", "--reference-name", "C-v1"]
    yield "map", "sptm_sart_map_check.py", [
        "--parent", out / "map-request", "--output", out / "map", "--reference-name", "C-v1"]
    yield "return", "sptm_sart_return_check.py", [
        "--parent", out / "map", "--output", out / "return", "--source-reference", "C-v1",
        "--caller", owner_caller]
    yield "dispatch", "sptm_sart_dispatch_check.py", [
        "--parent", out / "return", "--output", out / "dispatch", "--caller", dispatch_caller]


def run(args):
    out = args.output
    out.mkdir(parents=True, exist_ok=True)
    save(out / "experiment.json", dict(
        hypothesis="inherited source SART node completes its own parse/map/callback/owner return",
        expected="each actor retains its own tree, CPU, RAM, source bank and signed stack",
        reject="unknown dependency, isolated-template final state or unrelated caller tags",
        parent=str(args.parent), owner_caller=str(args.owner_caller),
        dispatch_caller=str(args.dispatch_caller), DT_publications=0,
        original_prefix_words_reexecuted=0, NVMe_continuation_executed=False))
    reports = []
    for name, script, arguments in commands(args.parent, out, args.owner_caller, args.dispatch_caller):
        folder = out / name
        folder.mkdir(parents=True, exist_ok=True)
        command = [sys.executable, "-B", str(HERE / script), *map(str, arguments)]
        try:
            check_path = folder / "C-v1/checks.json"
            if not check_path.exists():
                save(folder / "command.json", dict(command=command, target_cache_preserved=True))
                with (folder / "runner.log").open("w") as log:
                    process = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT)
                if process.returncode:
                    print((folder / "runner.log").read_text(), flush=True)
                    raise subprocess.CalledProcessError(process.returncode, command)
            report = load(check_path)
            assert report["status"] == "PASS", report
            for filename in ("target.json.gz", "C-v1/C.json.gz"):
                saved = load(folder / filename)
                assert saved["actual_main"] and saved["inherited_ADT"]
                assert not saved["explicit_defaults_input_at_8A004"]
                assert "isolated_template" not in saved
            reports.append(dict(scope=name, **report))
            print(name, report["instructions"], report["accesses"], report["stop"], "PASS", flush=True)
        except Exception:
            save(out / "failure.json", dict(scope=name, command=command,
                traceback=traceback.format_exc(), saved_targets_preserved=True))
            raise
    case = load(out / "dispatch/input.json.gz")
    assert int(reports[-1]["stop"], 16) == owner.f.base(case) + 0x8A3F8
    summary = dict(status="PASS_SPTM_IO_SOURCE_SART_FINISH", reports=reports,
        original_words=sum(row["instructions"] for row in reports),
        accesses=sum(row["accesses"] for row in reports), stop=reports[-1]["stop"],
        mutable_bytes=reports[-1]["mutable_bytes"], known_mask=reports[-1]["known_mask"],
        DT_publications=0, inherited_ADT=True, original_prefix_words_reexecuted=0,
        next_interface=dict(parent=str(out / "dispatch"),
            case=str(out / "dispatch/input.json.gz"),
            original=str(out / "dispatch/target.json.gz"),
            independent_C=str(out / "dispatch/C-v1/C.json.gz")),
        NVMe_continuation_executed=False)
    save(out / "checks.json", summary)
    print(json.dumps({key: value for key, value in summary.items() if key != "reports"}), flush=True)
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=PARENT)
    parser.add_argument("--output", type=Path, default=OUT)
    parser.add_argument("--owner-caller", type=Path, default=ROOT / "io-source-owner/publish")
    parser.add_argument("--dispatch-caller", type=Path, default=ROOT / "io-source-ranges/records")
    run(parser.parse_args())


if __name__ == "__main__":
    main()
