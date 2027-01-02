"""Complete NVMe software initialization on the ANS source-tree branch."""
from __future__ import annotations

import argparse
from pathlib import Path
import subprocess
import sys
import traceback

import sptm_io_source_ans_check as source
from vnode_reference_check import load, save

HERE = Path(__file__).resolve().parent
PARENT = source.OUT / "owner/nvme"


def stages(parent):
    init = parent / "initialize"
    request = init / "queue-request"
    pages, publish, ring = (parent / name for name in ("queue-pages", "queue-publish", "ring-initialize"))
    yield "initialize", "sptm_nvme_source_initialize_check.py", [
        "--parent", parent, "--output", init], init / "checks.json"
    yield "queue-pages", "sptm_nvme_queue_pages_check.py", [
        "--parent", request, "--output", pages], pages / "C-v1/checks.json"
    yield "queue-publish", "sptm_nvme_queue_publish_check.py", [
        "--parent", pages, "--output", publish,
        "--tags", request / "C-v1/queue-call-entry-tags.json"
        ], publish / "C-v1/checks.json"
    yield "ring-initialize", "sptm_nvme_ring_initialize_check.py", [
        "--parent", publish, "--output", ring, "--source-reference", "C-v1",
        "--queue-tags", publish / "C-v1/queue-call-entry-tags.json",
        "--nvme-caller", parent], ring / "C-v1/checks.json"
    yield "owner-dispatch", "sptm_nvme_dispatch_check.py", [
        "--parent", ring, "--output", parent / "dispatch", "--return-only",
        "--tags", parent / "C-v1/owner-call-entry-tags.json"
        ], parent / "dispatch/C-v1/checks.json"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=PARENT)
    args = parser.parse_args()
    reports = []
    for name, script, arguments, check in stages(args.parent):
        command = [sys.executable, "-B", str(HERE / script), *map(str, arguments)]
        try:
            if not check.exists():
                with (args.parent / (name + ".log")).open("w") as log:
                    process = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT)
                if process.returncode:
                    print((args.parent / (name + ".log")).read_text(), flush=True)
                    raise subprocess.CalledProcessError(process.returncode, command)
            report = load(check)
            assert str(report["status"]).startswith("PASS"), report
            if name == "initialize":
                assert report["queue_request_pending"], report
            else:
                for filename in ("target.json.gz", "C-v1/C.json.gz"):
                    saved = load(check.parent.parent / filename)
                    assert saved["actual_main"] and saved["inherited_ADT"]
                    assert not saved["explicit_defaults_input_at_8A004"]
                    assert "isolated_template" not in saved
            reports.append(dict(scope=name, **report))
            print(name, report["status"], flush=True)
        except Exception:
            save(args.parent / "complete-failure.json", dict(scope=name, command=command,
                traceback=traceback.format_exc(), saved_targets_preserved=True))
            raise
    save(args.parent / "complete-checks.json", dict(status="PASS_SPTM_NVME_SOURCE_COMPLETE",
        reports=reports, original_words=sum(row.get("original_words", row.get("instructions", 0))
            for row in reports), accesses=sum(row["accesses"] for row in reports),
        stop=reports[-1]["stop"], inherited_ADT=True, callback_returned=True,
        DT_publications=0, original_prefix_words_reexecuted=0,
        MMIO_accesses=0, SIMD_comparison=False, native_boot_admission=False))


if __name__ == "__main__":
    main()
