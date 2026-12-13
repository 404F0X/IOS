"""Actual same-stack kernel_pmap initialization and active data-bootstrap entry."""

from __future__ import annotations
import argparse, copy, ctypes as C, struct, subprocess
from pathlib import Path
import pmap_bootstrap_lock_group_check as group
from pmap_bootstrap_lock_group_check import (
    B,
    KC,
    U,
    Call,
    Bus,
    Read,
    Write,
    Action,
    load,
    save,
    compressed,
    memory,
    vr,
    pte,
    asid,
    frame,
)

HERE = Path(__file__).resolve().parent
ENTRY = B + 0x8141B10
DT = B + 0x8700A50
NAME = "same-active-kernel-pmap-to-DT-dependency"


class Result(C.Structure):
    _fields_ = (
        [("pending", Call)]
        + [
            (n, U)
            for n in "value stop missing width reads writes actions q_known_mask kernel_pmap root_va root_pa attribute num_asids bitmap_bytes mem_size pv_bytes".split()
        ]
        + [(n, C.c_uint) for n in "status returned data_call_entered pv_call_entered".split()]
    )


def bind(k):
    w, d, r = vr.source(k, [B + x for x in [0x8141ACC, 0x814CA24, 0x814CC68]])
    w = {
        p: v
        for p, v in w.items()
        if ENTRY <= p < B + 0x8141BE4
        or B + 0x814CA24 <= p < B + 0x814CA78
        or B + 0x814CC68 <= p < B + 0x814CC9C
    }
    d = {p: v for p, v in d.items() if p in w}
    r.update(
        build="21G93",
        words=[[p, v.hex(), *d[p]] for p, v in sorted(w.items())],
        source=[
            "xnu-10063.141.1/osfmk/arm64/sptm/pmap/pmap.c:1599 kernel_pmap initialization",
            "osfmk/arm64/sptm/pmap/pmap_data.c:276 pmap_data_bootstrap,1104 pmap_compute_pv_targets",
        ],
        actual_calls=[
            dict(pc=hex(B + 0x8141BE0), target=hex(B + 0x814CA24), return_pc=hex(B + 0x8141BE4)),
            dict(pc=hex(B + 0x814CA74), target=hex(B + 0x814CC68), return_pc=hex(B + 0x814CA78)),
            dict(pc=hex(B + 0x814CC98), target=hex(DT), return_pc=hex(B + 0x814CC9C)),
        ],
        strict_dependency="active-frame-aware SecureDTLookupEntry8700A50; existing secure_dt profile7 has opaque PAC/helper frames",
        next_callee_first_words=[[hex(DT + j), k.word(DT + j)[0].hex()] for j in (0, 4, 8)],
    )
    return w, d, r


def inputs(parent, out):
    t = load(parent / (group.NAME + "-target.json.gz"))
    g = load(parent / "C-v2" / (group.NAME + "-C.json.gz"))
    assert not t["status"] and t["stop"] == g["result"]["stop"] == ENTRY
    tc = copy.deepcopy(load(parent / "input.json.gz"))
    cc = copy.deepcopy(load(parent / "own-input.json.gz"))
    tp = asid.replay_read_proof(tc, t["accesses"])
    cp = asid.replay_read_proof(cc, g["accesses"])
    f = t["frame"]
    z = g["state"]
    tc.update(
        name=NAME,
        entry=ENTRY,
        stop_pc=DT,
        registers=f["x"],
        sp=f["sp"],
        initial_q=f["q"],
        initial_nzcv=f["nzcv"] << 28,
    )
    cc.update(
        name=NAME,
        entry=ENTRY,
        stop_pc=DT,
        registers=z["x"],
        sp=z["sp"],
        initial_q=struct.pack("<64Q", *z["q"]).hex(),
        initial_nzcv=z["nzcv"] << 28,
        known_mask=z["known_mask"],
        nzcv_known=z["nzcv_known"],
        q_known=z["q_known"],
    )
    retained = set(cc["retained_outer_frame_bytes"])
    retained.update(a + j for m, pc, a, n, raw in g["accesses"] if m == "w" for j in range(n))
    for c in (tc, cc):
        c["retained_verified_bytes"] = sorted(retained)
        c["q_known_mask"] = g["result"]["q_known_mask"]
    # Mark the DT entry as an unsupported callee, rather than a successful slice.
    tc["stop_pc"] = cc["stop_pc"] = B + 0x8141BE4
    assert tc["pauth"] == cc["pauth"] and tc["sp"] == cc["sp"]
    save(
        out / "parent-replay.json",
        dict(
            original_parent=str(parent / (group.NAME + "-target.json.gz")),
            own_parent=str(parent / "C-v2" / (group.NAME + "-C.json.gz")),
            original_effects=len(tp),
            own_C_effects=len(cp),
            retained_verified_bytes=len(retained),
            same_SP=hex(cc["sp"]),
            same_active_PAuth_context=True,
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
    machine = pte.uc.Uc(pte.uc.UC_ARCH_ARM64, pte.uc.UC_MODE_ARM)
    pte.configure(machine, c)

    @Read
    def read(_, pc, a, n, out):
        if any(a + j not in cells for j in range(n)):
            strict.append([1, pc, a, n])
            return 0
        raw = bytes(cells[a + j] for j in range(n))
        out[0] = int.from_bytes(raw, "little")
        accesses.append(["r", pc, a, n, raw.hex()])
        return 1

    @Write
    def write(_, pc, a, n, v):
        if any(a + j not in cells for j in range(n)):
            strict.append([2, pc, a, n])
            return 0
        raw = (v & ((1 << (8 * n)) - 1)).to_bytes(n, "little")
        cells.update(enumerate(raw, a))
        accesses.append(["w", pc, a, n, raw.hex()])
        return 1

    @Action
    def action(_, kind, pc, operand, out):
        assert kind == 17
        e = pte.pac(machine, c, kind, pc, operand, out[0], w)
        events.append(e)
        out[0] = e["value"]
        return 1

    bus = Bus(None, read, read, write, action)
    r = Result()
    f = frame.state(c)
    f.q[:] = struct.unpack("<64Q", bytes.fromhex(c["initial_q"]))
    g = asid.state_abi.State()
    lib.vm_pmap_bootstrap_kernel_reference(
        C.byref(bus), ENTRY, C.byref(f), c["q_known_mask"], C.byref(r), C.byref(g)
    )
    if r.status and not strict:
        strict.append([r.status, r.stop, r.missing, r.width])
    return dict(
        status=r.status,
        result=vr.pl.serial(r),
        state=vr.pl.serial(g),
        strict=strict,
        architecture_events=events,
        accesses=accesses,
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


def compare(c, t, g, path):
    produced = {a + j for m, pc, a, n, raw in t["accesses"] if m == "w" for j in range(n)}
    produced.update(c["retained_verified_bytes"])

    def applicable(a):
        return a in produced or not any(lo <= a < hi for lo, hi in c["private_ranges"])

    def beats(rows):
        return [
            [m, pc, a + j, min(8, n - j), raw[2 * j : 2 * (j + min(8, n - j))]]
            for m, pc, a, n, raw in rows
            for j in range(0, n, 8)
        ]

    errors = {}
    ta, ga = beats(t["accesses"]), beats(g["accesses"])
    tm, gm = memory(t["blocks"]), memory(g["blocks"])
    if ta != ga:
        j = next((j for j, (a, b) in enumerate(zip(ta, ga)) if a != b), min(len(ta), len(ga)))
        errors["accesses"] = dict(
            index=j,
            target=ta[max(0, j - 2) : j + 8],
            C=ga[max(0, j - 2) : j + 8],
            counts=[len(ta), len(ga)],
        )
    diff = [hex(a) for a in tm if applicable(a) and tm[a] != gm[a]]
    if diff:
        errors["RAM"] = diff[:32]
    if (t["status"], t["stop"], t["strict"]) != (g["status"], g["result"]["stop"], g["strict"]):
        errors["strict"] = [t["strict"], g["strict"], g["result"]]
    if t["architecture_events"] != g["architecture_events"]:
        errors["PAuth"] = [t["architecture_events"], g["architecture_events"]]
    tf = t["frame"]
    f = g["state"]
    diff = [j for j in range(31) if f["known_mask"] >> j & 1 and f["x"][j] != tf["x"][j]]
    if diff or f["sp"] != tf["sp"] or (f["nzcv_known"] and f["nzcv"] != tf["nzcv"]):
        errors["known_CPU"] = [diff, f, tf]
    tq = struct.unpack("<64Q", bytes.fromhex(tf["q"]))
    qd = [
        j
        for j in range(32)
        if g["result"]["q_known_mask"] >> j & 1
        and f["q"][j * 2 : j * 2 + 2] != list(tq[j * 2 : j * 2 + 2])
    ]
    if qd:
        errors["known_Q"] = qd
    p = g["result"]["pending"]
    z = t["pending"][0]
    if (p["pc"], p["target"], p["return_pc"], p["arguments"][:3]) != (
        z["pc"],
        z["target"],
        z["return_pc"],
        z["arguments"][:3],
    ):
        errors["pending"] = [p, z]
    save(path, errors)
    assert not errors, errors
    r = g["result"]
    assert (
        r["status"] == 4
        and r["stop"] == DT
        and not r["returned"]
        and r["data_call_entered"] == r["pv_call_entered"] == 1
        and len(g["architecture_events"]) == 2
    )
    assert (
        r["num_asids"] == 2048
        and r["bitmap_bytes"] == 256
        and r["mem_size"] == 0x20000000
        and r["pv_bytes"] == 0x40000
    )
    return dict(
        name=NAME,
        status="PASS",
        new_original_words=t["instructions"],
        ordered_accesses=len(ta),
        applicable_RAM_bytes=sum(applicable(a) for a in tm),
        known_GPR_mask=hex(f["known_mask"]),
        known_Q_mask=hex(r["q_known_mask"]),
        NZCV=f["nzcv"],
        SP=hex(f["sp"]),
        stop=hex(t["stop"]),
        strict=t["strict"],
        PAuth_actions=len(g["architecture_events"]),
        kernel_pmap=hex(r["kernel_pmap"]),
        root_va=hex(r["root_va"]),
        root_pa=hex(r["root_pa"]),
        attribute=hex(r["attribute"]),
        num_asids=r["num_asids"],
        bitmap_bytes=r["bitmap_bytes"],
        mem_size=hex(r["mem_size"]),
        pv_bytes=hex(r["pv_bytes"]),
        data_call_entered=True,
        pv_call_entered=True,
        pending=dict(
            pc=hex(p["pc"]),
            target=hex(p["target"]),
            return_pc=hex(p["return_pc"]),
            arguments=[hex(a) for a in p["arguments"][:3]],
        ),
        outer_pmap_returned=False,
    )


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", type=Path, default=Path("../../pmap-bootstrap-kernel"))
    p.add_argument("--parent", type=Path, default=Path("../../pmap-bootstrap-lock-group"))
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
            hypothesis="same active pmap caller can publish kernel_pmap and actually enter pmap_data_bootstrap/PV-target helper without importing the previous opaque-profile implementation",
            expected="normal2048-ASID parent produces roots/attributes/lock/counts, two active prologues and strict real SecureDTLookupEntry call",
            reject="opaque profile7 helper Frame, imported target CPU/RAM/keys, guessed hardware or successful DT service",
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
        print(dict(words=z["instructions"], stop=hex(z["stop"]), strict=z["strict"]))
        return
    co = out / a.reference_name
    co.mkdir(exist_ok=True)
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
            str(HERE / "pmap_bootstrap_kernel.c"),
            "-o",
            str(so),
        ],
        capture_output=True,
        text=True,
    )
    (co / "build.log").write_text(b.stdout + b.stderr)
    assert not b.returncode, b.stderr
    lib = C.CDLL(str(so.resolve()))
    lib.vm_pmap_bootstrap_kernel_reference.argtypes = [
        C.POINTER(Bus),
        U,
        C.POINTER(asid.state_abi.State),
        U,
        C.POINTER(Result),
        C.POINTER(asid.state_abi.State),
    ]
    cp = co / (NAME + "-C.json.gz")
    if not cp.exists():
        compressed(cp, reference(lib, c, w))
    row = compare(c, load(tp), load(cp), co / "difference.json")
    result = dict(
        status="PASS_PMAP_KERNEL_TO_ACTIVE_DT_DEPENDENCY",
        row=row,
        old_guest_or_C_reexecuted=0,
        target_RAM_Frame_or_keys_imported_into_C=False,
        same_active_CPU_context=True,
        real_outer_pmap_return=False,
        next_dependency="SecureDTLookupEntry8700A50 active Frame/known input closure; existing profile7 opaque helper does not supply it",
        continuation=dict(original_target=str(tp), own_raw_input=str(op), own_C_state=str(cp)),
    )
    save(co / "checks.json", result)
    print(result)


if __name__ == "__main__":
    main()
