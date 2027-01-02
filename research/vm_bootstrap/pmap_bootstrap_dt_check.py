"""Same active pmap SecureDT lookup with symbolic unknown register spills."""

from __future__ import annotations
import argparse
import copy
import ctypes as C
import struct
import subprocess
from pathlib import Path
import pmap_bootstrap_kernel_check as kernel
import secure_dt_check as dt
from pmap_bootstrap_kernel_check import (
    B,
    KC,
    U,
    Call,
    Action,
    load,
    save,
    compressed,
    memory,
    vr,
    pte,
    asid,
    frame,
    group,
)

HERE = Path(__file__).resolve().parent
ENTRY = B + 0x8700A50
NEXT = B + 0x8726C8C
NAME = "same-active-DT-to-phystokv"
TypedRead = C.CFUNCTYPE(C.c_int, C.c_void_p, U, U, C.c_uint, C.POINTER(U), C.POINTER(U))
TypedWrite = C.CFUNCTYPE(C.c_int, C.c_void_p, U, U, C.c_uint, U, U)


class TypedBus(C.Structure):
    _fields_ = [("opaque", C.c_void_p), ("read", TypedRead), ("write", TypedWrite), ("action", Action)]


class State(C.Structure):
    _fields_ = [("cpu", asid.state_abi.State), ("q_known_mask", U), ("origin", U * 31)]


class Result(C.Structure):
    _fields_ = (
        [("pending", Call)]
        + [
            (n, U)
            for n in "value stop missing width reads writes actions lookup_value lookup_returns property_returns skip_returns retab_returns plain_returns io_ranges io_count".split()
        ]
        + [(n, C.c_uint) for n in "status returned".split()]
    )


def bind(k):
    w, d, r = dt.bind(k)
    nw, nd, nr = vr.source(k, [B + x for x in [0x814CC68, 0x814CA24, 0x8727314]])
    w.update(nw)
    d.update(nd)
    w = {
        p: v
        for p, v in w.items()
        if ENTRY <= p < B + 0x8700FA8
        or B + 0x8125B88 <= p < B + 0x8125BC0
        or B + 0x814CC9C <= p < B + 0x814CDE8
        or B + 0x814CA78 <= p < B + 0x814CAB0
        or B + 0x8727314 <= p < B + 0x8727348
    }
    d = {p: v for p, v in d.items() if p in w}
    r.update(
        build="21G93",
        caller=nr,
        words=[[p, v.hex(), *d[p]] for p, v in sorted(w.items())],
        new_entry=hex(ENTRY),
        strict_next=hex(NEXT),
        unknown_spills="symbolic origins for unconsumed unknown GPRs; values never promoted to known",
    )
    return w, d, r


def inputs(parent, out):
    t = load(parent / (kernel.NAME + "-target.json.gz"))
    g = load(parent / "C-v2" / (kernel.NAME + "-C.json.gz"))
    assert t["stop"] == g["result"]["stop"] == ENTRY
    tc = copy.deepcopy(load(parent / "input.json.gz"))
    cc = copy.deepcopy(load(parent / "own-input.json.gz"))
    tp = asid.replay_read_proof(tc, t["accesses"])
    cp = asid.replay_read_proof(cc, g["accesses"])
    f = t["frame"]
    z = g["state"]
    tc.update(
        name=NAME,
        entry=ENTRY,
        stop_pc=B + 0x8141BE4,
        registers=f["x"],
        sp=f["sp"],
        initial_q=f["q"],
        initial_nzcv=f["nzcv"] << 28,
    )
    cc.update(
        name=NAME,
        entry=ENTRY,
        stop_pc=B + 0x8141BE4,
        registers=z["x"],
        sp=z["sp"],
        initial_q=struct.pack("<64Q", *z["q"]).hex(),
        initial_nzcv=z["nzcv"] << 28,
        known_mask=z["known_mask"],
        nzcv_known=z["nzcv_known"],
        q_known=z["q_known"],
    )
    retained = set(cc["retained_verified_bytes"])
    retained.update(a + j for m, pc, a, n, raw in g["accesses"] if m == "w" for j in range(n))
    for c in (tc, cc):
        c["retained_verified_bytes"] = sorted(retained)
        c["q_known_mask"] = g["result"]["q_known_mask"]
    save(
        out / "parent-replay.json",
        dict(
            original_parent=str(parent / (kernel.NAME + "-target.json.gz")),
            own_parent=str(parent / "C-v2" / (kernel.NAME + "-C.json.gz")),
            original_effects=len(tp),
            own_C_effects=len(cp),
            same_SP=hex(cc["sp"]),
            old_guest_or_C_reexecuted=0,
            target_RAM_Frame_or_keys_imported_into_C=False,
        ),
    )
    return tc, cc


def reference(lib, c, w):
    cells = memory(c["blocks"])
    accesses = []
    events = []
    strict = []
    origins = {}
    machine = pte.uc.Uc(pte.uc.UC_ARCH_ARM64, pte.uc.UC_MODE_ARM)
    pte.configure(machine, c)

    @TypedRead
    def read(_, pc, a, n, out, origin):
        if any(a + j not in cells for j in range(n)):
            strict.append([1, pc, a, n])
            return 0
        raw = bytes(cells[a + j] for j in range(n))
        out[0] = int.from_bytes(raw, "little")
        symbols = [origins.get(a + j) for j in range(n)]
        o = 0
        if any(symbols):
            o = (
                symbols[0][0]
                if symbols[0] and n == 8 and symbols == [(symbols[0][0], j) for j in range(8)]
                else (1 << 64) - 1
            )
        origin[0] = o
        accesses.append(["r", pc, a, n, raw.hex(), o])
        return 1

    @TypedWrite
    def write(_, pc, a, n, v, o):
        if any(a + j not in cells for j in range(n)):
            strict.append([2, pc, a, n])
            return 0
        if o:
            assert n == 8 and o in (28, 29), (hex(pc), n, o)
        raw = (v & ((1 << (8 * n)) - 1)).to_bytes(n, "little")
        cells.update(enumerate(raw, a))
        for j in range(n):
            if o:
                origins[a + j] = (o, j)
            else:
                origins.pop(a + j, None)
        accesses.append(["w", pc, a, n, raw.hex(), o])
        return 1

    @Action
    def action(_, kind, pc, operand, out):
        assert kind in (17, 18)
        e = pte.pac(machine, c, kind, pc, operand, out[0], w)
        events.append(e)
        out[0] = e["value"]
        return 1

    bus = TypedBus(None, read, write, action)
    r = Result()
    f = State()
    f.cpu = frame.state(c)
    f.cpu.q[:] = struct.unpack("<64Q", bytes.fromhex(c["initial_q"]))
    f.q_known_mask = c["q_known_mask"]
    for j in range(31):
        f.origin[j] = 0 if c["known_mask"] >> j & 1 else j + 1
    g = State()
    lib.vm_pmap_bootstrap_dt_reference(C.byref(bus), ENTRY, C.byref(f), C.byref(r), C.byref(g))
    if r.status and not strict:
        strict.append([r.status, r.stop, r.missing, r.width])
    return dict(
        status=r.status,
        result=vr.pl.serial(r),
        state=vr.pl.serial(g),
        strict=strict,
        architecture_events=events,
        accesses=accesses,
        unknown_memory=[[a, *v] for a, v in sorted(origins.items())],
        blocks=[
            dict(
                address=b["address"],
                data=bytes(
                    cells[b["address"] + j] for j in range(len(bytes.fromhex(b["data"])))
                ).hex(),
            )
            for b in c["blocks"]
        ],
    )


def compare(c, t, g, path, words, *, expected_lookup=(0xFFFFFFFF, 4, 1)):
    def beats(rows):
        return [
            [m, pc, a + j, min(8, n - j), raw[2 * j : 2 * (j + min(8, n - j))], o[0] if o else 0]
            for m, pc, a, n, raw, *o in rows
            for j in range(0, n, 8)
        ]

    errors = {}
    ta, ga = beats(t["accesses"]), beats(g["accesses"])
    unknown_proof = []
    defined = set(c["retained_verified_bytes"])
    if len(ta) != len(ga):
        errors["access_count"] = [len(ta), len(ga)]
    for j, (a, b) in enumerate(zip(ta, ga)):
        if a[0] == "r":
            assert all(
                p in defined or not any(lo <= p < hi for lo, hi in c["private_ranges"])
                for p in range(a[2], a[2] + a[3])
            ), ("unproduced private read", a)
        else:
            defined.update(range(a[2], a[2] + a[3]))
        if a[:4] != b[:4] or (not b[5] and a[4] != b[4]):
            errors["accesses"] = dict(
                index=j, target=ta[max(0, j - 2) : j + 6], C=ga[max(0, j - 2) : j + 6]
            )
            break
        if b[5]:
            o = b[5]
            assert o in (28, 29) and a[3] == 8
            actual = int.from_bytes(bytes.fromhex(a[4]), "little")
            assert actual == t["initial_frame"]["x"][o - 1]
            word = int.from_bytes(words[a[1]], "little")
            assert word & 0x3A000000 == 0x28000000 and bool(word >> 22 & 1) == (a[0] == "r")
            first = j + 1 < len(ta) and ta[j + 1][:2] == a[:2] and ta[j + 1][2] == a[2] + 8
            if not first:
                assert j and ta[j - 1][:2] == a[:2] and ta[j - 1][2] == a[2] - 8
            assert (word & 31 if first else (word >> 10) & 31) == o - 1
            unknown_proof.append(
                dict(
                    mode=a[0],
                    pc=hex(a[1]),
                    address=hex(a[2]),
                    bytes=8,
                    origin_register="X" + str(o - 1),
                    word=hex(word),
                )
            )
    tm, gm = memory(t["blocks"]), memory(g["blocks"])
    unknown = {a: (o, j) for a, o, j in g["unknown_memory"]}
    produced = set(c["retained_verified_bytes"])
    produced.update(a + j for m, pc, a, n, raw in t["accesses"] if m == "w" for j in range(n))

    def applicable(a):
        return a in produced or not any(lo <= a < hi for lo, hi in c["private_ranges"])

    diff = [hex(a) for a in tm if applicable(a) and a not in unknown and tm[a] != gm[a]]
    if diff:
        errors["known_RAM"] = diff[:32]
    for a, (o, j) in unknown.items():
        assert tm[a] == (t["initial_frame"]["x"][o - 1] >> (j * 8) & 255)
    if (t["status"], t["stop"], t["strict"]) != (g["status"], g["result"]["stop"], g["strict"]):
        errors["strict"] = [t["strict"], g["strict"], g["result"]]
    if t["architecture_events"] != g["architecture_events"]:
        errors["PAuth"] = [t["architecture_events"], g["architecture_events"]]
    tf = t["frame"]
    f = g["state"]["cpu"]
    orig = g["state"]["origin"]
    diff = [j for j in range(31) if f["known_mask"] >> j & 1 and f["x"][j] != tf["x"][j]]
    if diff or f["sp"] != tf["sp"] or (f["nzcv_known"] and f["nzcv"] != tf["nzcv"]):
        errors["known_CPU"] = [diff, f, tf]
    for j in (27, 28):
        assert (
            orig[j] == j + 1
            and not (f["known_mask"] >> j & 1)
            and tf["x"][j] == t["initial_frame"]["x"][j]
        )
    tq = struct.unpack("<64Q", bytes.fromhex(tf["q"]))
    qd = [
        j
        for j in range(32)
        if g["state"]["q_known_mask"] >> j & 1
        and f["q"][j * 2 : j * 2 + 2] != list(tq[j * 2 : j * 2 + 2])
    ]
    if qd:
        errors["known_Q"] = qd
    p = g["result"]["pending"]
    z = t["pending"][0]
    if (p["pc"], p["target"], p["return_pc"], p["arguments"][:2]) != (
        z["pc"],
        z["target"],
        z["return_pc"],
        z["arguments"][:2],
    ):
        errors["pending"] = [p, z]
    save(path, errors)
    save(
        path.parent / "unknown-spill-proof.json",
        dict(
            accesses=unknown_proof,
            final_unknown_bytes=len(unknown),
            unknown_X27_X28_restored=True,
            original_STP_LDP_register_order_verified=True,
            no_unproduced_private_byte_read=True,
            arbitrary_value_promoted_to_known=False,
        ),
    )
    assert not errors, errors
    r = g["result"]
    assert (
        r["status"] == 4
        and r["stop"] == NEXT
        and r["lookup_returns"] == 1
        and (r["lookup_value"], r["property_returns"], r["skip_returns"]) == expected_lookup
    )
    return dict(
        status="PASS",
        new_original_words=t["instructions"],
        ordered_accesses=len(ta),
        applicable_RAM_bytes=sum(applicable(a) for a in tm),
        known_RAM_bytes=sum(applicable(a) and a not in unknown for a in tm),
        unknown_spill_accesses=len(unknown_proof),
        unknown_RAM_bytes=len(unknown),
        known_GPR_mask=hex(f["known_mask"]),
        known_Q_mask=hex(g["state"]["q_known_mask"]),
        NZCV=f["nzcv"],
        SP=hex(f["sp"]),
        stop=hex(t["stop"]),
        lookup_value=hex(r["lookup_value"]),
        lookup_returns=r["lookup_returns"],
        property_returns=r["property_returns"],
        skip_returns=r["skip_returns"],
        RETABs=r["retab_returns"],
        plain_RET=r["plain_returns"],
        PAuth_actions=len(g["architecture_events"]),
        io_ranges=hex(r["io_ranges"]),
        io_count=r["io_count"],
        pending=dict(
            pc=hex(p["pc"]),
            target=hex(p["target"]),
            return_pc=hex(p["return_pc"]),
            arguments=[hex(a) for a in p["arguments"][:2]],
        ),
        outer_pmap_returned=False,
    )


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", type=Path, default=Path("../../pmap-bootstrap-dt"))
    p.add_argument("--parent", type=Path, default=Path("../../pmap-bootstrap-kernel"))
    p.add_argument(
        "--kernel",
        type=Path,
        default=Path(
            "../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload"
        ),
    )
    p.add_argument("--targets-only", action="store_true")
    p.add_argument("--reference-name", default="C-v2")
    a = p.parse_args()
    out = a.output
    out.mkdir(exist_ok=True, parents=True)
    k = KC(a.kernel)
    w, d, r = bind(k)
    save(out / "source.json", r)
    save(
        out / "experiment.json",
        dict(
            hypothesis="normal inherited DT lookup can return with X27/X28 preserved symbolically, then real null-node PV queries and IO getter advance to phystokv",
            expected="real absent/defaults returnFFFFFFFF, original helper RETABs, own IO0 inventory and next translation call; unknown spills/restores retain origins",
            reject="marking unknown carriers known, copying target RAM/CPU/keys into C or successful DT/translation service",
            old_guest_or_C_reexecuted=0,
        ),
    )
    ip = out / "input.json.gz"
    op = out / "own-input.json.gz"
    if not ip.exists():
        t, c = inputs(a.parent, out)
        compressed(ip, t)
        compressed(op, c)
    t, c = load(ip), load(op)
    tp = out / (NAME + "-target.json.gz")
    if not tp.exists():
        compressed(tp, group.original(t, w, d))
    if a.targets_only:
        z = load(tp)
        print(
            dict(
                words=z["instructions"],
                stop=hex(z["stop"]),
                strict=z["strict"],
                PAuth=len(z["architecture_events"]),
            )
        )
        return
    co = out / a.reference_name
    co.mkdir(exist_ok=True)
    lib = build(co)
    cp = co / (NAME + "-C.json.gz")
    if not cp.exists():
        compressed(cp, reference(lib, c, w))
    row = compare(c, load(tp), load(cp), co / "difference.json", w)
    result = dict(
        status="PASS_PMAP_ACTIVE_DT_AND_SYMBOLIC_SPILLS",
        row=row,
        old_guest_or_C_reexecuted=0,
        target_RAM_Frame_or_keys_imported_into_C=False,
        same_active_CPU_context=True,
        real_outer_pmap_return=False,
        next_dependency="actual phystokv8726C8C called814CAAC; own sparse RAM/typed CPU/origins retained",
    )
    save(co / "checks.json", result)
    print(result)


def build(co):
    so = co / "reference.so"
    b = subprocess.run(
        [
            "gcc",
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-shared",
            "-fPIC",
            str(HERE / "pmap_bootstrap_dt.c"),
            "-o",
            str(so),
        ],
        capture_output=True,
        text=True,
    )
    (co / "build.log").write_text(b.stdout + b.stderr)
    assert not b.returncode, b.stderr
    lib = C.CDLL(str(so.resolve()))
    lib.vm_pmap_bootstrap_dt_reference.argtypes = [
        C.POINTER(TypedBus),
        U,
        C.POINTER(State),
        C.POINTER(Result),
        C.POINTER(State),
    ]
    lib.vm_pmap_bootstrap_dt_service.argtypes = lib.vm_pmap_bootstrap_dt_reference.argtypes
    return lib


if __name__ == "__main__":
    main()
