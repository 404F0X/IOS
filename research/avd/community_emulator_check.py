"""Check the new community adapter and saved actual target runs only.

Reset runs are consumed, not repeated. Three short negative instruction runs
per firmware use explicitly diagnostic register inputs and never deliver IRQs.
"""
import argparse
import json
from pathlib import Path

import unicorn
from unicorn import arm_const as ar

from community_emulator import (PIN, TARGETS, TARGET_HASHES, adapter_class,
                                load_community, sha, target_blob, vector_entry)


def check(source, output):
    output = Path(output)
    community, receipt = load_community(source)
    cls = adapter_class(community)
    summary = json.loads((output / "results.json").read_text())
    assert summary["source_commit"] == PIN
    checks = []
    for revision, expected in ((0x198, (15672, 0x454, 60)),
                               (0x1A0, (18993, 0x47C, 64))):
        directory = output / f"revision-{revision:x}"
        result = json.loads((directory / "result.json").read_text())
        blob = (directory / "firmware.bin").read_bytes()
        layout = target_blob(blob, revision)
        trace = [json.loads(x) for x in (directory / "trace.jsonl").read_text().splitlines()]
        ram = (directory / "ram.bin").read_bytes()
        count, wfi, writes = expected
        assert len(trace) == count == result["instruction_hook_visits"]
        assert all(bytes.fromhex(t["bytes"]) == blob[t["pc"]:t["pc"] + len(bytes.fromhex(t["bytes"]))]
                   for t in trace)
        assert result["stop"] == dict(kind="wfi", pc=wfi, address=wfi)
        assert blob[wfi:wfi + 4] == b"\x30\xbf\xfd\xe7"
        assert result["bss_initialized_before_main"]
        assert ram[:12] == b"MainbootFwVn"
        assert result["ram_sha256"] == sha(ram)
        assert len(result["accesses"]) == writes
        assert all(e["op"] == "write" for e in result["accesses"])
        assert result["accesses"][-2]["address"] == 0x50010010
        assert result["accesses"][-2]["value"] == 0x22
        assert result["accesses"][-1]["address"] == 0x50010090
        assert result["accesses"][-1]["value"] == 1
        assert not result["hardware_defaults_installed"]
        assert not result["synthetic_irq_delivered"]
        vectors = [vector_entry(blob, irq) for irq in (1, 2, 4, 5)]
        assert all(e["handler"] != 0x619D for e in vectors)
        assert blob[vectors[2]["handler"] & ~1:(vectors[2]["handler"] & ~1) + 4] == b"\x30\xbf\xfd\xe7"
        checks.append(dict(revision=revision, kind="saved_target_reset",
            status="PASS", count=count, writes=writes, wfi=wfi,
            firmware_sha256=sha(blob), irq_vector_entries=vectors))
        # A single actual target LDR with diagnostic R0 establishes that mapped
        # hardware zeroes and uninitialized local RAM are never accepted as input.
        ldr = layout["main_entry"] + 0x10
        assert blob[ldr:ldr + 2] == b"\x01\x68"  # ldr r1, [r0]
        for address, expected_kind in ((0x50010058, "needs_mmio_read"),
                                       (0x10000000, "uninitialized_ram"),
                                       (0xF000, "uninitialized_ram")):
            machine = cls(directory / "firmware.bin", layout, 2)
            machine.map_mmio()
            machine.emu.reg_write(ar.UC_ARM_REG_R0, address)
            machine.emu.emu_start(ldr | 1, 0, count=1)
            assert machine.stop["kind"] == expected_kind
            assert machine.stop["address"] == address
            checks.append(dict(revision=revision, kind="diagnostic_missing_input",
                status="PASS", pc=ldr, input_r0=address, stop=machine.stop))
        mutated = bytearray(blob)
        mutated[-1] ^= 1
        try:
            target_blob(mutated, revision)
        except ValueError:
            checks.append(dict(revision=revision, kind="target_identity_rejection", status="PASS"))
        else:
            raise AssertionError("mutated target accepted")
    for revision in (0x1A0, 0x1A1):
        assert TARGETS[revision] == TARGETS[0x1A0]
        assert TARGET_HASHES[revision] == TARGET_HASHES[0x1A0]
    report = dict(status="PASS", checks=checks, check_count=len(checks),
        reset_runs_repeated=0, diagnostic_instructions=6,
        upstream_j293_default_irq=0x619D,
        revision_1a1="same exact firmware and local reset adapter as 1a0; no additional reset run")
    (output / "checks.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({k: report[k] for k in ("status", "check_count", "reset_runs_repeated",
                                            "diagnostic_instructions")}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    check(args.source, args.output)
