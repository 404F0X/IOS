"""Execute only the real PE_identify_machine call and compare a readable C ABI."""

from __future__ import annotations

import argparse
import ctypes as C
import struct
import subprocess
from pathlib import Path

import pmap_bootstrap_cpu_selection_check as selection
from pmap_bootstrap_cpu_selection_check import (
    B,
    KC,
    boot,
    cpu,
    group,
    load,
    memory,
    save,
    section,
    compressed,
)

HERE = Path(__file__).resolve().parent
ENTRY, STOP = B + 0x8702F60, B + 0x8702F64
CLOCK, SOC = B + 0xABA45A0, B + 0xABF8468
SP = selection.STACK - 0x100
FIELDS = (
    "bus_clock_rate_hz",
    "cpu_clock_rate_hz",
    "dec_clock_rate_hz",
    "bus_clock_rate_num",
    "bus_clock_rate_den",
    "bus_to_cpu_rate_num",
    "bus_to_cpu_rate_den",
    "bus_to_dec_rate_num",
    "bus_to_dec_rate_den",
    "timebase_frequency_hz",
    "timebase_frequency_num",
    "timebase_frequency_den",
    "bus_frequency_hz",
    "bus_frequency_min_hz",
    "bus_frequency_max_hz",
    "cpu_frequency_hz",
    "cpu_frequency_min_hz",
    "cpu_frequency_max_hz",
    "prf_frequency_hz",
    "prf_frequency_min_hz",
    "prf_frequency_max_hz",
    "mem_frequency_hz",
    "mem_frequency_min_hz",
    "mem_frequency_max_hz",
    "fix_frequency_hz",
)


class Result(C.Structure):
    _fields_ = [
        (name, C.c_uint64)
        for name in ("arm_io", "last_running_cpu", "running_cpus", "last_running_reg")
    ]


def put(cells, at, data):
    cells.update(enumerate(data, at))


def bind(k, out):
    words, decoded = selection.bind(k, out)
    w, d, source = boot.dt.vr.source(
        k, [B + off for off in (0x87021CC, 0x87025B0, 0x8700834, 0x8125FCC)]
    )
    words.update(w)
    decoded.update(d)
    raw = k.word(ENTRY)[0]
    words[ENTRY] = raw
    decoded[ENTRY] = ("bl", hex(B + 0x87021CC))
    save(
        out / "clock-source.json",
        dict(
            build="21G93",
            entry=ENTRY,
            stop=STOP,
            public="pexpert/arm/pe_identify_machine.c:33..187; pexpert/gen/device_tree.c:283..328",
            functions=source["functions"],
            words=[[pc, raw.hex(), *decoded[pc]] for pc, raw in sorted(words.items())],
        ),
    )
    return words, decoded


def component_input(k, root, full, own):
    raw = load(root / "running6-mask64/raw-input.json.gz")
    suffix = "C-v1/pe-C.json.gz" if own else "pe-target.json.gz"
    cells = memory(load(root / "running6-mask64" / suffix)["blocks"])
    declarations = []
    if full:
        pub = root / "topology-publication/ten-running6-arm-io"
        suffix = "C-v1/dt-C.json.gz" if own else "dt-target.json.gz"
        published = memory(load(pub / suffix)["blocks"])
        base, size, end, active = struct.unpack("<QQQI", cpu.read(published, boot.dt.ROOT, 28))
        assert base == raw["tree_address"] and end == base + size and active == 1
        put(cells, base, cpu.read(published, base, size))
        put(cells, boot.dt.ROOT, cpu.read(published, boot.dt.ROOT, 28))
        raw["tree_size"] = size
    for address, count in ((CLOCK, 0xC8), (SOC, 0x40), (B + 0x700FE70, 32)):
        data, proof = section(k, address, count)
        for i, v in enumerate(data):
            assert cells.setdefault(address + i, v) == v, hex(address + i)
        declarations.append(dict(address=address, bytes=count, source=proof, data=data.hex()))
    # The saved C PE component deliberately exposes no helper CPU frame. Use
    # an explicit equal ordinary call ABI at the real caller BL in both actors.
    # The BL, every DT/string callee, and every authenticated return execute.
    x = [0x1122000000000000 + i for i in range(31)]
    x[0], x[29] = boot.handoff.BOOT_COPY, SP + 0xE0
    return dict(
        raw,
        blocks=cpu.blocks(cells),
        entry=ENTRY,
        stop_pc=STOP,
        sp=SP,
        registers=x,
        initial_q="a5" * 512,
        initial_nzcv=0,
        architecture={},
        private_ranges=[[selection.STACK - 0x4000, selection.STACK]],
        component_scope="explicit same ordinary call ABI at actual PE caller BL; independent own published DT/RAM",
        full_arm_io=full,
        clock_declarations=declarations,
        parent_checkpoint=str(
            root / "running6-mask64" / ("C-v1/pe-C.json.gz" if own else "pe-target.json.gz")
        ),
    )


def reference(lib, arg):
    cells = memory(arg["blocks"])
    base, size, end, active = struct.unpack("<QQQI", cpu.read(cells, boot.dt.ROOT, 28))
    assert end == base + size
    tree = cpu.read(cells, base, size)
    clocks = C.create_string_buffer(cpu.read(cells, CLOCK, 0xC8), 0xC8)
    soc = C.create_string_buffer(cpu.read(cells, SOC, 0x40), 0x40)
    result = Result()
    status = lib.vm_boot_pe_clock(tree, size, base, active, SOC, soc, clocks, C.byref(result))
    assert status >= 0, status
    put(cells, CLOCK, bytes(clocks))
    put(cells, SOC, bytes(soc))
    return dict(
        status=0,
        stop=STOP,
        strict=[],
        semantic_return=status,
        result={key: getattr(result, key) for key, _ in Result._fields_},
        component_scope=arg["component_scope"],
        blocks=cpu.blocks(cells),
    )


def run(k, root, out, full, words, decoded, lib):
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    ta = component_input(k, root, full, False)
    ca = component_input(k, root, full, True)
    tp = out / "target.json.gz"
    if not tp.exists():
        compressed(out / "input.json.gz", ta)
        target = group.original(ta, words, decoded, limit=1000000)
        assert target["status"] == 0 and target["stop"] == STOP, (
            target["strict"],
            target["pending"][:1],
        )
        compressed(tp, target)
    assert load(out / "input.json.gz") == ta
    compressed(out / "own-input.json.gz", ca)
    target = load(tp)
    print(
        dict(
            path=str(tp),
            words=target["instructions"],
            stop=hex(target["stop"]),
            status=target["status"],
            strict=target["strict"],
            pending=target["pending"][:1],
        ),
        flush=True,
    )
    assert target["status"] == 0 and target["stop"] == STOP and not target["strict"]
    cp = co / "C.json.gz"
    own = reference(lib, ca)
    compressed(cp, own)
    tc, cc = memory(target["blocks"]), memory(own["blocks"])
    assert tc.keys() == cc.keys()
    private = (
        (selection.STACK - 0x4000, selection.STACK),
        (boot.handoff.STACK, boot.handoff.STACK + 0x8000),
        (boot.pe.STACK, boot.pe.STACK + 0x4000),
    )

    def public(a):
        return not any(lo <= a < hi for lo, hi in private)

    diff = [hex(a) for a in tc if public(a) and tc[a] != cc[a]]
    save(co / "differences.json", diff)
    assert not diff, diff[:20]
    # Every known callee-saved register and the caller SP are checked directly.
    assert target["frame"]["sp"] == SP
    assert target["frame"]["x"][19:30] == ta["registers"][19:30]
    values = dict(zip(FIELDS, struct.unpack("<25Q", cpu.read(cc, CLOCK, 0xC8))))
    checks = dict(
        status="PASS",
        original_instructions=target["instructions"],
        original_accesses=len(target["accesses"]),
        public_bytes=sum(public(a) for a in tc),
        stop=hex(STOP),
        clock=values,
        soc_base=hex(int.from_bytes(cpu.read(cc, SOC + 0x38, 8), "little")),
        independent=own["result"],
        full_arm_io=full,
        comparison="all declared RAM except own and parent private helper stacks; caller SP and x19..x29",
        copied_target_RAM_into_C=False,
        old_guest_or_C_reexecuted=0,
    )
    save(co / "checks.json", checks)
    print(checks, flush=True)
    return checks


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "--root",
        type=Path,
        default=Path(
            "../../pmap-bootstrap-defaults/phystokv/zero/thread/cpu-entries/linear/cpu-selection"
        ),
    )
    p.add_argument(
        "--kernel",
        type=Path,
        default=Path(
            "../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload"
        ),
    )
    a = p.parse_args()
    out = a.root / "pe-clock"
    out.mkdir(parents=True, exist_ok=True)
    save(
        out / "experiment.json",
        dict(
            hypothesis="real PE_identify_machine reads published CPU6 running properties and returns after complete clock publication; missing arm-io takes original untouched-table early return",
            expected="same complete clock/SoC public bytes from independent C and actual KC; no hardware instruction or opaque callee",
            reject="unknown memory, unsupported instruction or public byte mismatch",
            boundary=[ENTRY, STOP],
            old_guest_or_C_reexecuted=0,
        ),
    )
    k = KC(a.kernel)
    words, decoded = bind(k, out)
    so = out / "pe-clock.so"
    build = subprocess.run(
        [
            "gcc",
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-shared",
            "-fPIC",
            str(HERE / "pmap_bootstrap_pe_clock.c"),
            "-o",
            str(so),
        ],
        capture_output=True,
        text=True,
    )
    (out / "build.log").write_text(build.stdout + build.stderr)
    assert build.returncode == 0, build.stderr
    lib = C.CDLL(str(so.resolve()))
    lib.vm_boot_pe_clock.argtypes = [
        C.c_void_p,
        C.c_size_t,
        C.c_uint64,
        C.c_uint,
        C.c_uint64,
        C.c_void_p,
        C.c_void_p,
        C.POINTER(Result),
    ]
    rows = [
        run(k, a.root, out, True, words, decoded, lib),
        run(k, a.root, out / "compact", False, words, decoded, lib),
    ]
    save(out / "checks.json", rows)


if __name__ == "__main__":
    main()
