"""Continue the new source-tree main to NVMe's pending callback8E56C."""
from __future__ import annotations

import argparse
from pathlib import Path
import subprocess
import sys
import traceback

import sptm_io_next_owner_check as next_owner
from vnode_reference_check import load, save

ROOT = next_owner.io.inventory.ROOT
PARENT = ROOT / "io-source-owner/sart/dispatch"
OUT = ROOT / "io-source-owner/nvme"


def run(parent=PARENT, out=OUT):
    parent, out = Path(parent), Path(out)
    out.mkdir(parents=True, exist_ok=True)
    command = [sys.executable, "-B", str(Path(__file__).with_name("sptm_io_next_owner_check.py")),
               "--parent", str(parent), "--output", str(out)]
    try:
        check = out / "C-v1/checks.json"
        if not check.exists():
            save(out / "command.json", dict(command=command, parent=str(parent),
                target_cache_preserved=True, original_prefix_words_reexecuted=0))
            with (out / "runner.log").open("w") as log:
                process = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT)
            if process.returncode:
                print((out / "runner.log").read_text(), flush=True)
                raise subprocess.CalledProcessError(process.returncode, command)
        report = load(check)
        assert report["status"] == "PASS"
        case = load(out / "input.json.gz")
        expected = next_owner.io.f.base(case) + next_owner.END
        for filename in ("target.json.gz", "C-v1/C.json.gz"):
            saved = load(out / filename)
            assert saved["actual_main"] and saved["inherited_ADT"]
            assert not saved["explicit_defaults_input_at_8A004"]
            assert "isolated_template" not in saved
            assert (saved["result"]["stop"] if "result" in saved else saved["stop"]) == expected
        assert report["callback_pending"] and not report["callback_executed"]
        summary = dict(report, status="PASS_SPTM_IO_SOURCE_NVME_BOUNDARY",
            parent=str(parent), inherited_ADT=True, actual_main=True,
            explicit_defaults_input_at_8A004=False, DT_publications=0,
            next_interface=dict(parent=str(out), case=str(out / "input.json.gz"),
                original=str(out / "target.json.gz"), independent_C=str(out / "C-v1/C.json.gz")))
        save(out / "checks.json", summary)
        print(summary["status"], report["instructions"], report["accesses"],
              report["mutable_bytes"], report["stop"], flush=True)
        return summary
    except Exception:
        save(out / "failure.json", dict(traceback=traceback.format_exc(), command=command,
            saved_targets_preserved=True))
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=PARENT)
    parser.add_argument("--output", type=Path, default=OUT)
    args = parser.parse_args()
    run(args.parent, args.output)


if __name__ == "__main__":
    main()
