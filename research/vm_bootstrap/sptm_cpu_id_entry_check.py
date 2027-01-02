"""Continue the live pmap CPU-ID request through the thread-aware pre-hook."""

from __future__ import annotations

import argparse
import struct
from pathlib import Path

import sptm_register_cpu_entry_check as bridge
from pmap_bootstrap_cpu_selection_check import B, KC, CASES, cpu
from pmap_bootstrap_at_check import compressed, load, memory, save

ENTRY = B + 0xA8C8CC4
MODES = ("gxf-unknown", "software-inactive-gxf")


def inputs(folder, mode):
    parent = folder / "active-pmap"
    tp = load(parent / "percpu-physical-id-target.json.gz")
    cp = load(parent / "C-v1/percpu-physical-id-C.json.gz")
    assert tp["stop"] == cp["result"]["stop"] == ENTRY
    tc = load(parent / "input.json.gz")
    cc = load(parent / "C-v1/own-input.json.gz")
    f, s = tp["frame"], cp["state"]
    z = s["cpu"]
    tc.update(
        entry=ENTRY,
        stop_pc=bridge.GUARD,
        registers=f["x"],
        sp=f["sp"],
        initial_q=f["q"],
        initial_nzcv=f["nzcv"] << 28,
        blocks=tp["blocks"],
    )
    cc.update(
        entry=ENTRY,
        stop_pc=bridge.GUARD,
        registers=z["x"],
        sp=z["sp"],
        initial_q=struct.pack("<64Q", *z["q"]).hex(),
        initial_nzcv=z["nzcv"] << 28,
        blocks=cp["blocks"],
        known_mask=z["known_mask"],
        nzcv_known=z["nzcv_known"],
        q_known=z["q_known"],
        q_known_mask=s["q_known_mask"],
        origin=s["origin"],
        unknown_memory=cp["unknown_memory"],
        expected_request=19,
    )
    assert tc["architecture"] == cc["architecture"]
    assert tc["sp"] == cc["sp"]
    assert tc["registers"][0] == cc["registers"][0]
    assert tc["registers"][16] == cc["registers"][16] == 19
    thread = cc["architecture"]["tpidr_el1"]
    before = []
    for c in (tc, cc):
        before.append(int.from_bytes(cpu.read(memory(c["blocks"]), thread + 0x1A8, 4), "little"))
        assert "gxf_status_el1" not in c["architecture"]
        if mode == "software-inactive-gxf":
            c["architecture"]["gxf_status_el1"] = 0
    assert before == [0, 0]
    return (
        tc,
        cc,
        dict(
            live_pmap_caller_preserved=True,
            producer=str(parent),
            inherited_thread=hex(thread),
            preemption_count=0,
            topology_registration_completed=False,
            request_completed=False,
            explicit_GXF_input=mode == "software-inactive-gxf",
        ),
    )


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--q", type=Path, default=Path("../.."))
    p.add_argument(
        "--kernel",
        type=Path,
        default=Path(
            "../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload"
        ),
    )
    args = p.parse_args()
    root = args.q / "pmap-bootstrap-defaults/phystokv/zero/thread/cpu-entries/linear/cpu-selection"
    source = root / "cpu-id-entry"
    source.mkdir(exist_ok=True)
    words, decoded = bridge.bind(KC(args.kernel), source)
    run = bridge.build(source)
    for name, running, mask in CASES:
        if running is None:
            continue
        folder = root / name
        for mode in MODES:
            out = folder / "active-pmap/guarded-entry" / mode
            co = out / "C-v1"
            co.mkdir(parents=True, exist_ok=True)
            if (co / "checks.json").exists():
                print(name, mode, "saved PASS")
                continue
            tc, cc, producer = inputs(folder, mode)
            compressed(out / "input.json.gz", tc)
            compressed(co / "own-input.json.gz", cc)
            save(out / "producer.json", producer)
            tp, cp = out / "target.json.gz", co / "C.json.gz"
            if not tp.exists():
                compressed(tp, bridge.target(tc, words, decoded))
            if not cp.exists():
                compressed(cp, bridge.reference(run, cc, words))
            target, own = load(tp), load(cp)
            bridge.compare(tc, cc, target, own, co)
            thread = cc["architecture"]["tpidr_el1"]
            assert int.from_bytes(cpu.read(memory(own["blocks"]), thread + 0x1A8, 4), "little") == 1
            report = load(co / "checks.json")
            report.update(
                thread=hex(thread),
                preemption_before=0,
                preemption_after=1,
                same_active_pmap_context=True,
            )
            save(co / "checks.json", report)


if __name__ == "__main__":
    main()
