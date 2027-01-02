"""New read-only source query checks; never runs the old producer/exit flows."""
import json
from pathlib import Path

import monitor_copy_source as source

OUT = source.Q / "sptm-boot-region-transition-live/monitor-copy-source"


def main():
    actors = {actor: source.load_copy_source(actor) for actor in ("target", "C")}
    target, own = actors["target"], actors["C"]
    assert target.data == own.data
    assert (target.copy_va, target.copy_pa) == (own.copy_va, own.copy_pa)
    assert len(target.data) == 1160
    for result in actors.values():
        assert result.summary["unique_written_bytes"] == 1160
        assert result.summary["retired_copy_stores"] == 148
    negatives = {}
    try:
        source.read_copy_source(lambda address, width: own.data[:-1], own.regions, own.monitor_base + 0x4000)
        raise AssertionError("short physical read accepted")
    except ValueError as exc:
        assert exc.args[0] == ("short BootArgs copy", own.copy_pa + 1159, 1)
        negatives["last_byte_withheld"] = dict(missing_pa=hex(own.copy_pa + 1159), missing_bytes=1)
    try:
        source.copy_location(own.monitor_base + 0x4000, ())
        raise AssertionError("missing physical mapping accepted")
    except KeyError:
        negatives["region_missing"] = "unresolved normal address"
    report = dict(status="PASS_PRE_CONSTRUCTOR_COPY_SOURCE", actors={k: v.summary for k, v in actors.items()},
                  actor_bytes_equal=True, negatives=negatives,
                  dependencies=["Python standard library", "sptm_loader_backing.py", "retained actor snapshots", "local SPTM payload"],
                  scope="Read-only memory/data journals; no producer execution. No raw payload or command-line export.")
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "checks.json").write_text(json.dumps(report, indent=2) + "\n")
    print(report["status"], "bytes", len(own.data), "stores", own.summary["retired_copy_stores"],
          "X1", hex(own.copy_va), "exit_outputs_read", False)


if __name__ == "__main__":
    main()
