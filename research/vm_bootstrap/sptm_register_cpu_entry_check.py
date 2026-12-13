"""Resume the first topology registration call to its guarded-entry dependency."""

from __future__ import annotations

import argparse
import ctypes as C
import struct
import subprocess
from pathlib import Path

import pmap_bootstrap_cpu_selection_check as selection
from pmap_bootstrap_cpu_selection_check import B, KC, cpu, group
from pmap_bootstrap_at_check import compressed, load, memory, save
from pmap_bootstrap_dt_check import State, TypedBus, TypedRead, TypedWrite
from pmap_bootstrap_kernel_check import Action, U, vr

HERE = Path(__file__).resolve().parent
CALL, GUARD = B + 0x815B890, B + 0xA8C8CDC
TPIDR, GXF = B + 0x7FC5368, B + 0x7FC537C
FULL = (1 << 64) - 1
MODES = ("unknown", "software-inactive-gxf")


class Result(C.Structure):
    _fields_ = [(k, U) for k in "stop missing width reads writes actions request physical".split()] + [
        ("status", C.c_uint),
        ("request_ready", C.c_uint),
    ]


def bind(k, out):
    words, decoded = {}, {}
    cs = selection.boot.dt.Cs(selection.boot.dt.CS_ARCH_ARM64, selection.boot.dt.CS_MODE_ARM)
    for lo, hi in (
        (CALL, CALL + 4),
        (B + 0x8727460, B + 0x8727474),
        (B + 0xA8C8CC4, GUARD + 4),
        (B + 0x7FC5358, B + 0x7FC5398),
    ):
        for pc in range(lo, hi, 4):
            raw = k.word(pc)[0]
            ins = next(cs.disasm(raw, pc), None)
            if ins is None:
                assert pc == GUARD and raw == bytes.fromhex("20142000")
                decoded[pc] = ("genter", "#0")
            else:
                decoded[pc] = (ins.mnemonic, ins.op_str)
            words[pc] = raw
    save(
        out / "registration-source.json",
        dict(
            build="21G93",
            entry=CALL,
            guarded_entry=GUARD,
            public=["osfmk/arm64/machine_routines.c:1147", "osfmk/arm64/locore.s:2090..2235"],
            words=[[pc, v.hex(), *decoded[pc]] for pc, v in sorted(words.items())],
        ),
    )
    return words, decoded


def inputs(folder, mode):
    raw = load(folder / "raw-input.json.gz")
    prior = load(folder / "parse-target.json.gz")
    f = prior["frame"]
    assert f["pc"] == CALL and f["sp"] == selection.STACK - 0x120
    own = load(folder / "C-v1/selection-C.json.gz")
    fields = memory(own["blocks"])
    physical = int.from_bytes(cpu.read(fields, selection.ROWS + 4, 4), "little")
    assert physical == f["x"][0] == own["report"]["physical"]
    architecture = {} if mode == "unknown" else dict(tpidr_el1=0, gxf_status_el1=0)
    tc = dict(
        raw,
        blocks=prior["blocks"],
        entry=CALL,
        stop_pc=GUARD,
        registers=f["x"],
        sp=f["sp"],
        initial_q=f["q"],
        initial_nzcv=f["nzcv"] << 28,
        architecture=architecture,
    )
    # The reference owns a callee-ABI state; public data comes from its
    # independent topology producer. The pending original parser is retained.
    x = [0] * 31
    x[0] = physical
    cc = dict(
        raw,
        blocks=own["blocks"],
        entry=CALL,
        stop_pc=GUARD,
        registers=x,
        sp=selection.STACK - 0x120,
        initial_q="00" * 512,
        initial_nzcv=0,
        architecture=architecture,
        known_mask=1,
        nzcv_known=0,
        q_known=0,
        origin=[0] + list(range(2, 32)),
    )
    return (
        tc,
        cc,
        dict(
            pending_parser_frame=f,
            original_keeps_full_parser_frame=True,
            C_entry="callee ABI with independently produced X0 and opaque caller registers",
            physical=physical,
            native_observation=False,
            request_completed=False,
            topology_loop_completed=False,
        ),
    )


def sysread(architecture, kind, pc, operand, events):
    name = {8: "tpidr_el1", 29: "gxf_status_el1"}[kind]
    assert (pc, operand) == {8: (TPIDR, 0xD538D089), 29: (GXF, 0xD53EF80E)}[kind]
    event = dict(kind=kind, pc=pc, operand=operand, known=name in architecture)
    if event["known"]:
        event["value"] = architecture[name]
    events.append(event)
    return event


def target(c, words, decoded):
    def system(machine, pc, op, word, events):
        assert op == "mrs" and pc in (TPIDR, GXF)
        kind, reg = (8, 9) if pc == TPIDR else (29, 14)
        event = sysread(c["architecture"], kind, pc, word, events)
        if event["known"]:
            machine.reg_write(group.frame.features.data.raw_oracle.GPR[reg], event["value"])
        return event["known"]

    return group.original(c, words, decoded, system=system)


def build(out):
    dest = out / "register.so"
    subprocess.run(
        [
            "gcc",
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fPIC",
            "-shared",
            str(HERE / "sptm_register_cpu_entry.c"),
            "-o",
            str(dest),
        ],
        check=True,
    )
    run = C.CDLL(str(dest.resolve())).vm_sptm_register_cpu_entry_reference
    run.argtypes = [C.POINTER(TypedBus), U, C.POINTER(State), C.POINTER(Result), C.POINTER(State)]
    return run


def reference(run, c, words):
    cells = memory(c["blocks"])
    origins = {a: (tag, j) for a, tag, j in c.get("unknown_memory", [])}
    rows, events, strict = [], [], []
    machine = group.pte.uc.Uc(group.pte.uc.UC_ARCH_ARM64, group.pte.uc.UC_MODE_ARM)
    group.pte.configure(machine, c)

    @TypedRead
    def read(_, pc, address, n, value, origin):
        if any(address + j not in cells for j in range(n)):
            strict.append([1, pc, address, n])
            return 0
        raw = bytes(cells[address + j] for j in range(n))
        sym = [origins.get(address + j) for j in range(n)]
        tag = 0
        if any(sym):
            assert n == 8 and sym[0] and sym == [(sym[0][0], j) for j in range(8)]
            tag = sym[0][0]
        value[0], origin[0] = int.from_bytes(raw, "little"), tag
        rows.append(["r", pc, address, n, raw.hex(), tag])
        return 1

    @TypedWrite
    def write(_, pc, address, n, value, origin):
        if any(address + j not in cells for j in range(n)):
            strict.append([2, pc, address, n])
            return 0
        raw = (value & ((1 << (8 * n)) - 1)).to_bytes(n, "little")
        cells.update(enumerate(raw, address))
        for j in range(n):
            if origin:
                origins[address + j] = (origin, j)
            else:
                origins.pop(address + j, None)
        rows.append(["w", pc, address, n, raw.hex(), origin])
        return 1

    @Action
    def action(_, kind, pc, operand, output):
        if kind in (17, 18):
            event = group.pte.pac(machine, c, kind, pc, operand, output[0], words)
            events.append(event)
        else:
            event = sysread(c["architecture"], kind, pc, operand, events)
            if not event["known"]:
                strict.append([3, pc, operand, 0])
                return 0
        output[0] = event["value"]
        return 1

    state = State()
    state.cpu.x[:] = c["registers"]
    state.cpu.sp, state.cpu.sp_known = c["sp"], 1
    state.cpu.known_mask, state.cpu.nzcv_known = c["known_mask"], c["nzcv_known"]
    state.cpu.nzcv = c["initial_nzcv"] >> 28
    state.cpu.q[:] = struct.unpack("<64Q", bytes.fromhex(c["initial_q"]))
    state.cpu.q_known = c["q_known"]
    state.q_known_mask = c.get("q_known_mask", 0)
    state.origin[:] = c["origin"]
    result, final = Result(), State()
    bus = TypedBus(None, read, write, action)
    run(C.byref(bus), c["entry"], C.byref(state), C.byref(result), C.byref(final))
    if result.status and not strict:
        strict.append([result.status, result.stop, result.missing, result.width])
    return dict(
        result=vr.pl.serial(result),
        state=vr.pl.serial(final),
        accesses=rows,
        architecture_events=events,
        strict=strict,
        blocks=cpu.blocks(cells),
        unknown_memory=[[a, origin, j] for a, (origin, j) in sorted(origins.items())],
    )


def beats(rows):
    return [
        [m, pc, a + j, min(8, n - j), raw[2 * j : 2 * (j + min(8, n - j))]]
        for m, pc, a, n, raw in rows
        for j in range(0, n, 8)
    ]


def compare(tc, cc, t, own, out):
    diffs = {}
    observed = beats(t["accesses"])
    expected = []
    for mode, pc, a, n, raw, origin in own["accesses"]:
        if origin:
            assert n == 8 and 1 <= origin <= 31
            raw = tc["registers"][origin - 1].to_bytes(8, "little").hex()
        expected.append([mode, pc, a, n, raw])
    if observed != expected:
        diffs["accesses"] = dict(target=observed, C=expected)
    tm, cm = memory(t["blocks"]), memory(own["blocks"])
    assert tm.keys() == cm.keys()
    symbolic = {a: (tag, j) for a, tag, j in own["unknown_memory"]}
    written = {a + j for m, pc, a, n, raw in observed if m == "w" for j in range(n)}
    private = tuple(cc.get("private_ranges", [])) + (
        (selection.boot.handoff.STACK, selection.boot.handoff.STACK + 0x8000),
        (selection.boot.pe.STACK, selection.boot.pe.STACK + 0x4000),
        (selection.STACK - 0x4000, selection.STACK),
    )
    retained = set(cc.get("retained_verified_bytes", []))
    compared = 0
    ram = []
    for a, value in cm.items():
        if a not in written and a not in retained and any(lo <= a < hi for lo, hi in private):
            continue
        if a in symbolic:
            tag, j = symbolic[a]
            value = (tc["registers"][tag - 1] >> (8 * j)) & 0xFF
        compared += 1
        if tm[a] != value:
            ram.append(hex(a))
    if ram:
        diffs["RAM"] = ram[:32]
    if t["strict"] != own["strict"]:
        diffs["strict"] = [t["strict"], own["strict"]]
    if t["architecture_events"] != own["architecture_events"]:
        diffs["architecture"] = [t["architecture_events"], own["architecture_events"]]
    tf, state = t["frame"], own["state"]
    cf = state["cpu"]
    registers = []
    for j in range(31):
        if cf["known_mask"] >> j & 1:
            value = cf["x"][j]
        else:
            assert state["origin"][j] == j + 1
            value = tc["registers"][j]
        if tf["x"][j] != value:
            registers.append(j)
    if registers or tf["sp"] != cf["sp"] or (cf["nzcv_known"] and tf["nzcv"] != cf["nzcv"]):
        diffs["CPU"] = dict(registers=registers, target_sp=tf["sp"], C_sp=cf["sp"])
    tq = struct.unpack("<64Q", bytes.fromhex(tf["q"]))
    bad_q = [
        j
        for j in range(32)
        if state["q_known_mask"] >> j & 1 and cf["q"][2 * j : 2 * j + 2] != list(tq[2 * j : 2 * j + 2])
    ]
    if bad_q:
        diffs["known_Q"] = bad_q
    r = own["result"]
    if (t["stop"], t["status"]) != (r["stop"], r["status"]):
        diffs["endpoint"] = [t["stop"], t["status"], r]
    save(out / "difference.json", diffs)
    assert not diffs, diffs
    complete = bool(r["request_ready"])
    assert r["request"] == cc.get("expected_request", 14) and r["physical"] == tc["registers"][0]
    unknown = TPIDR if "tpidr_el1" not in cc["architecture"] else GXF
    assert r["stop"] == (GUARD if complete else unknown)
    assert cf["sp"] == tc["sp"] - (0 if complete else 0x30)
    save(
        out / "checks.json",
        dict(
            status="PASS",
            new_original_words=t["instructions"],
            ordered_accesses=len(observed),
            compared_ram_bytes=compared,
            typed_unknown_bytes=len(symbolic),
            physical=r["physical"],
            request=r["request"],
            request_ready=complete,
            stop=hex(r["stop"]),
            sp=hex(cf["sp"]),
            native_observation=False,
            registration_completed=False,
            topology_loop_completed=False,
            known_GPR_mask=hex(cf["known_mask"]),
        ),
    )
    print(
        out.parent.name, tc["architecture"], "PASS", t["instructions"], r["physical"], hex(r["stop"])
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
    words, decoded = bind(KC(args.kernel), root)
    run = build(root)
    for name, running, mask in selection.CASES:
        if running is None:
            continue
        folder = root / name
        for mode in MODES:
            out = folder / "registration" / mode
            co = out / "C-v1"
            co.mkdir(parents=True, exist_ok=True)
            if (co / "checks.json").exists():
                print(name, mode, "saved PASS")
                continue
            tc, cc, source = inputs(folder, mode)
            compressed(out / "input.json.gz", tc)
            compressed(co / "own-input.json.gz", cc)
            save(out / "producer.json", source)
            tp = out / "target.json.gz"
            if not tp.exists():
                compressed(tp, target(tc, words, decoded))
            cp = co / "C.json.gz"
            if not cp.exists():
                compressed(cp, reference(run, cc, words))
            compare(tc, cc, load(tp), load(cp), co)


if __name__ == "__main__":
    main()
