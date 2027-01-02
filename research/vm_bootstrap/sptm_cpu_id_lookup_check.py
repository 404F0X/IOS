"""Consume the CPU0 record from the completed resource-registration producer."""

from __future__ import annotations

import argparse
import copy
import ctypes as C
import subprocess
from pathlib import Path

import sptm_entry_slot_cpu_permissions_serial_check as serial
from vnode_reference_check import Bus, U, compressed, load, save

START, END = 0x734E4, 0x896B8


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--q", type=Path, default=Path("../.."))
    args = p.parse_args()
    root = args.q / "sptm-entry-slot-cpu/j717ap-cpus/reservation/permissions/serial-cpu"
    source = root / "cpu-resource-return"
    out = root / "cpu-id-handler"
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    if (co / "checks.json").exists():
        print("saved PASS")
        return
    c = load(source / "input.json.gz")
    c["helper_ranges"] += [[START, 0x73638]]
    base = serial.f.base(c)
    saved_target = load(source / "target.json.gz")
    saved_own = load(source / "C-v2/C.json.gz")
    packet_root = args.q / (
        "pmap-bootstrap-defaults/phystokv/zero/thread/cpu-entries/linear/"
        "cpu-selection/running0/active-pmap/guarded-entry/software-inactive-gxf"
    )
    packet_t = load(packet_root / "target.json.gz")
    packet_c = load(packet_root / "C-v1/C.json.gz")
    assert packet_t["frame"]["x"][16] == packet_c["result"]["request"] == 19
    physical = packet_c["result"]["physical"]
    assert physical == packet_t["frame"]["x"][0] == 0
    target_input, own_input = copy.deepcopy(saved_target), copy.deepcopy(saved_own)
    target_input["stop"] = base + START
    target_input["frame"]["pc"] = base + START
    own_input["result"]["stop"] = base + START
    target_input["frame"]["x"][0] = physical
    target_input["frame"]["x"][30] = base + END
    own_input["final_state"]["x"][0] = physical
    own_input["final_state"]["x"][30] = base + END
    own_input["final_state"]["known_mask"] |= (1 << 30) | 1
    compressed(out / "input.json.gz", c)
    compressed(out / "target-function-input.json.gz", target_input)
    compressed(co / "own-function-input.json.gz", own_input)
    save(
        out / "producer.json",
        dict(
            pending_boot_frame=saved_target["frame"],
            pending_own_boot_frame=saved_own["final_state"],
            record_source=str(source),
            physical_source=str(packet_root),
            entry=hex(base + START),
            explicit_return_pc=hex(base + END),
            separate_handler_ABI=True,
            GENTER_transition_completed=False,
            result_installed_in_AP=False,
        ),
    )
    domain = serial.live.restore(c, target_input, START)
    words = domain.main_words
    # Binding is a read-only receipt. No old instruction scope executes.
    save(
        out / "source.json",
        dict(
            handler=hex(base + START),
            public_request=19,
            words=[[pc, words[pc].hex()] for pc in range(base + START, base + 0x73638, 4)],
            record_fields=dict(physical=0xDC0, logical=0xDC8, stride=0xE40),
        ),
    )
    domain.main_reader.close()
    tp, cp = out / "target.json.gz", co / "C.json.gz"
    if not tp.exists():
        compressed(tp, serial.original(c, target_input, START, END))
    dest = co / "reference.so"
    subprocess.run(
        [
            "gcc",
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-shared",
            "-fPIC",
            str(Path(__file__).with_name("sptm_cpu_id_lookup.c")),
            "-o",
            str(dest),
        ],
        check=True,
    )
    run = C.CDLL(str(dest.resolve())).vm_sptm_cpu_id_lookup_reference
    run.argtypes = [
        C.POINTER(Bus),
        U,
        U,
        C.POINTER(serial.State),
        U,
        C.POINTER(serial.Result),
        C.POINTER(serial.State),
    ]
    if not cp.exists():
        compressed(cp, serial.reference(c, own_input, START, END, run))
    target, own = load(tp), load(cp)
    report = serial.prior.cpu_lookup.compare_state(target, own)
    assert target["instructions"] == 18 and own["result"]["returned"]
    assert own["final_state"]["x"][0] == target["frame"]["x"][0] == 0
    assert own["final_state"]["sp"] == own_input["final_state"]["sp"]
    report.update(
        status="PASS",
        physical=physical,
        logical=0,
        separate_handler_ABI=True,
        GENTER_transition_completed=False,
        result_installed_in_AP=False,
    )
    save(co / "checks.json", report)
    print(report)


if __name__ == "__main__":
    main()
