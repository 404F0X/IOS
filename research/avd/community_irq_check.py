"""Consume new IRQ runs, compare architecture frame with C, check resumption."""
import argparse
import ctypes as ct
import json
from pathlib import Path
import struct
import subprocess

from community_irq import (BANK_ABI, EXC_RETURN, FRAME_REGS, RAM_BASE, enter_irq,
    frame_words, reg, restore_checkpoint, restore_saved, sha)


def check(source, output):
    output = Path(output)
    library = output / "irq_frame.so"
    subprocess.run(["gcc", "-shared", "-fPIC", "-O2", "-o", str(library),
                    str(Path(__file__).with_name("community_irq_frame.c"))], check=True)
    c = ct.CDLL(str(library))
    ptr = ct.POINTER(ct.c_uint32)
    c.avd_irq_stack.argtypes = [ptr, ct.c_uint32, ptr]
    c.avd_irq_stack.restype = ct.c_uint32
    c.avd_irq_unstack.argtypes = [ct.c_uint32, ptr, ptr]
    c.avd_irq_unstack.restype = ct.c_uint32
    summary = json.loads((output / "results.json").read_text())
    checks = []
    for result in summary["results"]:
        revision, irq = result["revision"], result["irq"]
        p = output / f"revision-{revision:x}-irq-{irq}"
        saved = Path(result["source_saved_frame"])
        prev = json.loads((saved / "result.json").read_text())
        firmware = (saved / "firmware.bin").read_bytes()
        ram = (p / "ram.bin").read_bytes()
        entry = result["events"][0]
        trace = [json.loads(x) for x in (p / "trace.jsonl").read_text().splitlines()]
        assert all(bytes.fromhex(t["bytes"]) == firmware[t["pc"]:t["pc"] + len(bytes.fromhex(t["bytes"]))]
                   for t in trace)
        assert result["reset_instructions_reexecuted"] == 0
        assert result["mmio_accesses"] == []
        assert result["firmware_sha256"] == sha(firmware)
        assert result["ram_sha256"] == sha(ram)
        assert entry["exc_return"] == EXC_RETURN
        assert entry["padding_bytes"] == 4
        assert entry["frame_sp"] % 8 == 0
        offset = entry["frame_sp"] - RAM_BASE
        assert list(struct.unpack_from("<8I", ram, offset)) == entry["words"]
        inputs = (ct.c_uint32 * 9)(*[prev["registers"][n] for n in FRAME_REGS], prev["registers"]["sp"])
        stacked = (ct.c_uint32 * 8)()
        assert c.avd_irq_stack(inputs, 1, stacked) == entry["frame_sp"]
        assert list(stacked) == entry["words"]
        restored = (ct.c_uint32 * 9)()
        assert c.avd_irq_unstack(entry["frame_sp"], stacked, restored) == prev["registers"]["sp"]
        assert list(restored)[:6] == list(inputs)[:6]
        assert restored[6] == prev["registers"]["pc"] + 2
        assert restored[7] == prev["registers"]["xpsr"]
        if irq in (1, 2):
            assert result["stop"]["kind"] == "uninitialized_ram"
            assert result["stop"]["address"] == (0x10002894 if irq == 1 else 0x1000108C)
            assert result["registers"]["ipsr"] == irq + 16
            assert result["active_irq"] == irq
            assert result["new_retired_instructions"] == (6 if irq == 1 else 4)
            # Restore this new pending handler and re-attempt its blocked load.
            # With no new input it must execute zero instructions and preserve
            # the entire saved Frame and RAM, including the exception stack.
            machine, _, _ = restore_checkpoint(source, p)
            before = {n: reg(machine, n) for n in result["registers"]}
            machine.emu.emu_start(reg(machine, "pc") | 1, 0)
            after = {n: reg(machine, n) for n in result["registers"]}
            assert before == after
            assert machine.stop == result["stop"]
            assert len(machine.trace) == 1  # blocked original LDRD, not retired
            assert bytes(machine.emu.mem_read(RAM_BASE, len(ram))) == ram
            checks.append(dict(revision=revision, irq=irq,
                kind="zero_instruction_checkpoint_resume", status="PASS"))
        else:
            assert irq == 5 and trace[0]["bytes"] == "7047"
            assert len(result["events"]) == 2
            assert result["events"][1]["nvic_active"] is False
            assert result["active_irq"] is None
            assert result["registers"]["ipsr"] == 0
            assert result["stop"] == prev["stop"]
            assert result["new_retired_instructions"] == 2
            for n, v in prev["registers"].items():
                assert result["registers"][n] == v
        checks.append(dict(revision=revision, irq=irq,
            kind="target_instructions_and_C_basic_frame", status="PASS"))
    # The entry guard requires explicit bank provenance. No IRQ instruction run.
    one = summary["results"][0]
    machine, saved, blob = restore_saved(source, one["source_saved_frame"], one["revision"])
    try:
        enter_irq(machine, saved, blob, 1, {})
    except ValueError:
        checks.append(dict(kind="missing_bank_rejected", status="PASS"))
    else:
        raise AssertionError("missing bank accepted")
    # Exercise no-padding model without rerunning any target path.
    regs = dict(saved["registers"], sp=saved["registers"]["sp"] & ~7)
    sp, words = frame_words(regs, 1)
    arr = (ct.c_uint32 * 9)(*[regs[n] for n in FRAME_REGS], regs["sp"])
    out = (ct.c_uint32 * 8)()
    assert c.avd_irq_stack(arr, 1, out) == sp and list(out) == words
    assert not words[7] & (1 << 9)
    checks.append(dict(kind="eight_byte_aligned_stack_C", status="PASS"))
    report = dict(status="PASS", checks=checks, check_count=len(checks),
                  new_retired_target_instructions=sum(r["new_retired_instructions"] for r in summary["results"]),
                  reset_instructions_reexecuted=0)
    (output / "checks.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({k:report[k] for k in ("status", "check_count", "new_retired_target_instructions",
                                           "reset_instructions_reexecuted")}))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    check(args.source, args.output)
