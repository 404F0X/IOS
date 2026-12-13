"""Same-stack libsptm phystokv and pmap data allocation, from saved DT endpoints."""

from __future__ import annotations

import argparse
import copy
import ctypes as C
import struct
import subprocess
from pathlib import Path

from pmap_bootstrap_dt_check import State, TypedBus, TypedRead, TypedWrite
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
ENTRY = B + 0x8726C8C
NAME = "same-active-phystokv-to-PVH-zero-dependency"
PARENT_NAME = "same-active-DT-to-phystokv"


class Result(C.Structure):
    _fields_ = (
        [("pending", Call)]
        + [
            (n, U)
            for n in (
                "value stop missing width reads writes actions translation_returns "
                "translation_rows pp_attr_pa pp_attr_va pv_head_pa pv_head_va "
                "ptd_root_pa ptd_root_va ptd_pages ptd_bytes clear_pa clear_va clear_bytes"
            ).split()
        ]
        + [(n, C.c_uint) for n in ("status returned clear_started").split()]
    )


def bind(k):
    words, decoded, source = vr.source(k, [B + n for n in (0x8726C8C, 0x814CA24, 0x7FC0C00)])
    words = {
        pc: raw
        for pc, raw in words.items()
        if B + 0x8726C8C <= pc < B + 0x8726D1C
        or B + 0x814CAB0 <= pc < B + 0x814CC20
        or B + 0x7FC0C00 <= pc < B + 0x7FC0D28
    }
    decoded = {pc: d for pc, d in decoded.items() if pc in words}
    source.update(
        build="21G93",
        entry=hex(ENTRY),
        words=[[pc, raw.hex(), *decoded[pc]] for pc, raw in sorted(words.items())],
        source="osfmk/arm64/sptm/pmap/pmap_data.c:276..395; actual libsptm24B translation rows and zero implementation",
        scope="saved684-byte or J717AP4028-byte tree endpoint, each own active state; strict backing/cache/CPU dependencies",
    )
    return words, decoded, source


def inputs(parent, out, *, defaults=False):
    parent_name = "j717ap-defaults-to-phystokv" if defaults else PARENT_NAME
    parent_version = "C-v1" if defaults else "C-v2"
    expected_tree_size = 4028 if defaults else 684
    t = load(parent / (parent_name + "-target.json.gz"))
    g = load(parent / parent_version / (parent_name + "-C.json.gz"))
    assert t["stop"] == g["result"]["stop"] == ENTRY
    tc = copy.deepcopy(load(parent / "input.json.gz"))
    cc = copy.deepcopy(load(parent / "own-input.json.gz"))
    tp = asid.replay_read_proof(tc, t["accesses"])
    cp = asid.replay_read_proof(cc, [a[:5] for a in g["accesses"]])
    f, z = t["frame"], g["state"]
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
        registers=z["cpu"]["x"],
        sp=z["cpu"]["sp"],
        initial_q=struct.pack("<64Q", *z["cpu"]["q"]).hex(),
        initial_nzcv=z["cpu"]["nzcv"] << 28,
        known_mask=z["cpu"]["known_mask"],
        nzcv_known=z["cpu"]["nzcv_known"],
        q_known=z["cpu"]["q_known"],
        origin=z["origin"],
        unknown_memory=g["unknown_memory"],
    )
    retained = set(cc["retained_verified_bytes"])
    retained.update(
        a + j for mode, pc, a, n, raw, origin in g["accesses"] if mode == "w" for j in range(n)
    )
    for c in (tc, cc):
        c["retained_verified_bytes"] = sorted(retained)
        c["q_known_mask"] = z["q_known_mask"]
        assert c["tree_size"] == expected_tree_size
    save(
        out / "parent-replay.json",
        dict(
            original_parent=str(parent / (parent_name + "-target.json.gz")),
            own_parent=str(parent / parent_version / (parent_name + "-C.json.gz")),
            original_effects=len(tp),
            own_C_effects=len(cp),
            retained_bytes=len(retained),
            inherited_unknown_bytes=len(g["unknown_memory"]),
            same_SP=hex(cc["sp"]),
            parent_C_version=parent_version,
            tree_bytes=expected_tree_size,
            defaults=defaults,
            old_guest_or_C_reexecuted=0,
            target_RAM_Frame_or_keys_imported_into_C=False,
            raw_input_changed=False,
        ),
    )
    return tc, cc


def reference(lib, c, words, *, system_action=None, dt_service=False, follow_tunables=False,
              sequence=False):
    cells = memory(c["blocks"])
    accesses, events, strict = [], [], []
    origins = {a: (origin, offset) for a, origin, offset in c["unknown_memory"]}
    machine = pte.uc.Uc(pte.uc.UC_ARCH_ARM64, pte.uc.UC_MODE_ARM)
    pte.configure(machine, c)

    @TypedRead
    def read(_, pc, address, size, value, origin):
        if any(address + j not in cells for j in range(size)):
            strict.append([1, pc, address, size])
            return 0
        raw = bytes(cells[address + j] for j in range(size))
        symbols = [origins.get(address + j) for j in range(size)]
        symbol = 0
        if any(symbols):
            symbol = (
                symbols[0][0]
                if symbols[0] and size == 8 and symbols == [(symbols[0][0], j) for j in range(8)]
                else (1 << 64) - 1
            )
        value[0], origin[0] = int.from_bytes(raw, "little"), symbol
        accesses.append(["r", pc, address, size, raw.hex(), symbol])
        return 1

    @TypedWrite
    def write(_, pc, address, size, value, origin):
        if any(address + j not in cells for j in range(size)):
            strict.append([2, pc, address, size])
            return 0
        if origin:
            assert size == 8 and 1 <= origin <= 31
            assert any(lo <= address and address + size <= hi for lo, hi in c["private_ranges"])
        raw = (value & ((1 << (size * 8)) - 1)).to_bytes(size, "little")
        cells.update(enumerate(raw, address))
        for j in range(size):
            if origin:
                origins[address + j] = (origin, j)
            else:
                origins.pop(address + j, None)
        accesses.append(["w", pc, address, size, raw.hex(), origin])
        return 1

    @Action
    def action(_, kind, pc, operand, output):
        if system_action is not None:
            return system_action(machine, c, words, events, kind, pc, operand, output)
        if kind == 8:
            assert (pc, operand) == (B + 0x814CC1C, 0xD538D088)
            assert "tpidr_el1" not in c["architecture"]
            events.append(dict(kind=kind, pc=pc, operand=operand, known=False))
            return 0
        if kind == 10:
            assert pc == B + 0x7FC0C48
            if "cpu_profile" not in c:
                return 0
            assert c["cpu_profile"] == dict(
                dczid_el0=4, zva_el1_allowed=True, native_observation=False
            )
            aligned = operand & ~63
            if any(aligned + j not in cells for j in range(64)):
                output[0] = 2
                return 0
            events.append(
                dict(kind="dc_zva", pc=pc, word=0xD50B7423, operand=operand, aligned=aligned, bytes=64)
            )
            for j in range(64):
                write(None, pc, aligned + j, 1, 0, 0)
            return 1
        assert (kind, pc) in ((17, B + 0x7FC0C00), (18, B + 0x7FC0C74))
        event = pte.pac(machine, c, kind, pc, operand, output[0], words)
        events.append(event)
        output[0] = event["value"]
        return 1

    bus = TypedBus(None, read, write, action)
    extra = ()
    if sequence:
        invoke, result = lib.vm_pmap_bootstrap_startup_sequence, Result()
        invoke.argtypes = [*lib.vm_pmap_bootstrap_phystokv_reference.argtypes, U]
        extra = (c["stop_pc"],)
    elif dt_service:
        from pmap_bootstrap_dt_check import Result as DTResult
        invoke, result = lib.vm_pmap_bootstrap_dt_service, DTResult()
    elif follow_tunables:
        invoke, result = lib.vm_pmap_bootstrap_follow_tunables, Result()
    else:
        invoke, result = lib.vm_pmap_bootstrap_phystokv_reference, Result()
    initial, final = State(), State()
    initial.cpu = frame.state(c)
    initial.cpu.q[:] = struct.unpack("<64Q", bytes.fromhex(c["initial_q"]))
    initial.q_known_mask = c["q_known_mask"]
    initial.origin[:] = c["origin"]
    invoke(C.byref(bus), c["entry"], C.byref(initial), C.byref(result), C.byref(final), *extra)
    if result.status and not strict:
        strict.append([result.status, result.stop, result.missing, result.width])
    return dict(
        status=result.status,
        result=vr.pl.serial(result),
        state=vr.pl.serial(final),
        strict=strict,
        accesses=accesses,
        architecture_events=events,
        unknown_memory=[[a, *symbol] for a, symbol in sorted(origins.items())],
        blocks=[
            dict(
                address=block["address"],
                data=bytes(
                    cells[block["address"] + j] for j in range(len(bytes.fromhex(block["data"])))
                ).hex(),
            )
            for block in c["blocks"]
        ],
    )


def compare_state(c, target, own, path, *, target_input=None):
    def beats(rows):
        return [
            [
                mode,
                pc,
                address + j,
                min(8, size - j),
                raw[2 * j : 2 * (j + min(8, size - j))],
                origins[0] if origins else 0,
            ]
            for mode, pc, address, size, raw, *origins in rows
            for j in range(0, size, 8)
        ]

    errors = {}
    ta, ca = beats(target["accesses"]), beats(own["accesses"])
    # Resolve a saved opaque register only in the comparison. The C bus
    # retains its symbolic bytes and never consumes the target register.
    tags = {a: (tag, j) for a, tag, j in c["unknown_memory"]}
    symbols = {
        origin: (target["initial_frame"]["x"][j], c["registers"][j])
        for j, origin in enumerate(c["origin"]) if origin
    }
    if target_input is not None:
        # A caller may have spilled its opaque FP and installed a concrete
        # frame pointer before entering this slice. Resolve that symbol from
        # the matching input spill, never from the callee's current FP.
        inputs = memory(target_input["blocks"]), memory(c["blocks"])
        for a, (origin, offset) in tags.items():
            if offset or not all(tags.get(a + j) == (origin, j) for j in range(8)):
                continue
            pair = tuple(int.from_bytes(bytes(m[a + j] for j in range(8)), "little") for m in inputs)
            assert symbols.setdefault(origin, pair) == pair
    for row in ca:
        mode, pc, address, size, raw, origin = row
        if origin:
            assert size == 8 and 1 <= origin <= 31
            assert int.from_bytes(bytes.fromhex(raw), "little") == symbols[origin][1]
            row[4] = symbols[origin][0].to_bytes(8, "little").hex()
            row[5] = 0
        if mode == "w" and (origin or tags):
            for j in range(size):
                if origin:
                    tags[address + j] = (origin, j)
                else:
                    tags.pop(address + j, None)
    if ta != ca:
        index = next(
            (j for j, pair in enumerate(zip(ta, ca)) if pair[0] != pair[1]), min(len(ta), len(ca))
        )
        errors["accesses"] = dict(
            index=index,
            counts=[len(ta), len(ca)],
            target=ta[max(0, index - 2) : index + 7],
            C=ca[max(0, index - 2) : index + 7],
        )
    produced = set(c["retained_verified_bytes"])
    for mode, pc, address, size, raw, origin in ca:
        if mode == "r":
            assert all(
                a in produced or not any(lo <= a < hi for lo, hi in c["private_ranges"])
                for a in range(address, address + size)
            ), ("unproduced private read", hex(pc), hex(address))
        else:
            produced.update(range(address, address + size))
    tm, cm = memory(target["blocks"]), memory(own["blocks"])
    unknown = {a: (origin, offset) for a, origin, offset in own["unknown_memory"]}
    assert unknown == tags

    def applicable(address):
        return address in produced or not any(lo <= address < hi for lo, hi in c["private_ranges"])

    different = [hex(a) for a in tm if applicable(a) and a not in unknown and tm[a] != cm[a]]
    if different:
        errors["known_RAM"] = different[:32]
    for address, (origin, offset) in unknown.items():
        assert 1 <= origin <= 31
        assert tm[address] == (symbols[origin][0] >> (offset * 8) & 255)
        assert cm[address] == (symbols[origin][1] >> (offset * 8) & 255)
    result, final = own["result"], own["state"]["cpu"]
    tf = target["strict_before_frame"] if target["status"] else target["frame"]
    if (target["status"], target["stop"], target["strict"]) != (
        own["status"],
        result["stop"],
        own["strict"],
    ):
        errors["strict"] = [target["strict"], own["strict"], result]
    if target["architecture_events"] != own["architecture_events"]:
        errors["PAuth"] = [target["architecture_events"], own["architecture_events"]]
    different = [j for j in range(31) if final["known_mask"] >> j & 1 and final["x"][j] != tf["x"][j]]
    if different or final["sp"] != tf["sp"] or (final["nzcv_known"] and final["nzcv"] != tf["nzcv"]):
        errors["known_CPU"] = [different, final, tf]
    for j, origin in enumerate(own["state"]["origin"]):
        assert bool(final["known_mask"] >> j & 1) == (origin == 0)
        if origin:
            assert origin == j + 1 and (tf["x"][j], final["x"][j]) == symbols[origin]
    tq = struct.unpack("<64Q", bytes.fromhex(tf["q"]))
    different_q = [
        j
        for j in range(32)
        if own["state"]["q_known_mask"] >> j & 1
        and final["q"][2 * j : 2 * j + 2] != list(tq[2 * j : 2 * j + 2])
    ]
    if different_q:
        errors["known_Q"] = different_q
    assert not target["pending"]
    save(path, errors)
    assert not errors, errors
    return dict(
        status="PASS",
        new_original_words=target["instructions"],
        ordered_accesses=len(ta),
        applicable_RAM_bytes=sum(applicable(a) for a in tm),
        known_RAM_bytes=sum(applicable(a) and a not in unknown for a in tm),
        unknown_RAM_bytes=len(unknown),
        known_GPR_mask=hex(final["known_mask"]),
        known_Q_mask=hex(own["state"]["q_known_mask"]),
        SP=hex(final["sp"]),
        NZCV=final["nzcv"],
    )


def compare(c, target, own, path):
    common = compare_state(c, target, own, path)
    result = own["result"]
    cm = memory(own["blocks"])
    assert result["status"] == 2 and result["stop"] == B + 0x7FC0C20
    assert result["translation_returns"] == target["trace"].count(B + 0x8726D00) == 4
    assert result["translation_rows"] == 16
    assert result["ptd_pages"] == 1 and result["ptd_bytes"] == 0x4000
    assert result["clear_bytes"] == 0x54000 and result["clear_started"] == 1
    assert result["missing"] == result["clear_va"] == B + 0x40200000 and result["width"] == 8
    assert all(result["clear_va"] + j not in cm for j in range(result["clear_bytes"]))
    receipts = [
        dict(pc=hex(pc), output=hex(a), value=hex(int.from_bytes(bytes.fromhex(raw), "little")))
        for mode, pc, a, n, raw, origin in own["accesses"]
        if mode == "w" and pc == B + 0x8726CFC
    ]
    save(
        path.parent / "translation-receipts.json",
        dict(
            actual_plain_returns=4,
            raw_rows_examined=16,
            outputs=receipts,
            published_pp_attr=dict(
                address=hex(B + 0x79D88A8),
                physical=hex(result["pp_attr_pa"]),
                virtual=hex(result["pp_attr_va"]),
            ),
            published_pv_head=dict(
                address=hex(B + 0x79D88B0),
                physical=hex(result["pv_head_pa"]),
                virtual=hex(result["pv_head_va"]),
            ),
            ptd_root=dict(
                physical=hex(result["ptd_root_pa"]),
                virtual=hex(result["ptd_root_va"]),
                pages=result["ptd_pages"],
            ),
            clear=dict(
                physical=hex(result["clear_pa"]),
                virtual=hex(result["clear_va"]),
                bytes=result["clear_bytes"],
                admitted_output_bytes=0,
            ),
            inherited_unknown_RAM_bytes=common["unknown_RAM_bytes"],
            unknown_registers_preserved=True,
            no_unproduced_private_byte_read=True,
            raw_input_changed=False,
            tree_bytes=c["tree_size"],
        ),
    )
    return dict(
        **common,
        translation_RET=4,
        translation_rows=16,
        PAuth_actions=len(own["architecture_events"]),
        pp_attr_va=hex(result["pp_attr_va"]),
        pv_head_va=hex(result["pv_head_va"]),
        ptd_root_va=hex(result["ptd_root_va"]),
        clear_va=hex(result["clear_va"]),
        clear_bytes=result["clear_bytes"],
        first_missing_write=dict(
            pc=hex(result["stop"]), address=hex(result["missing"]), bytes=result["width"]
        ),
        no_zero_output_byte_written=True,
        pmap_data_returned=False,
        outer_pmap_returned=False,
    )


def build_library(co, *, extra_sources=()):
    so = co / "reference.so"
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
            str(HERE / "pmap_bootstrap_phystokv.c"),
            *map(str, extra_sources),
            "-o",
            str(so),
        ],
        capture_output=True,
        text=True,
    )
    (co / "build.log").write_text(build.stdout + build.stderr)
    assert build.returncode == 0, build.stderr
    lib = C.CDLL(str(so.resolve()))
    lib.vm_pmap_bootstrap_phystokv_reference.argtypes = [
        C.POINTER(TypedBus),
        U,
        C.POINTER(State),
        C.POINTER(Result),
        C.POINTER(State),
    ]
    lib.vm_pmap_bootstrap_follow_tunables.argtypes = lib.vm_pmap_bootstrap_phystokv_reference.argtypes
    return lib


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        help="default: ../../pmap-bootstrap-phystokv, or ../../pmap-bootstrap-defaults/phystokv with --defaults",
    )
    parser.add_argument(
        "--parent",
        type=Path,
        help="default: ../../pmap-bootstrap-dt, or ../../pmap-bootstrap-defaults with --defaults",
    )
    parser.add_argument(
        "--defaults",
        action="store_true",
        help="resume saved J717AP4028-byte defaults-positive parent C-v1 instead of DT C-v2",
    )
    parser.add_argument(
        "--kernel",
        type=Path,
        default=Path(
            "../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload"
        ),
    )
    parser.add_argument("--targets-only", action="store_true")
    parser.add_argument("--reference-name", default="C-v2")
    args = parser.parse_args()
    parent = args.parent or Path(
        "../../pmap-bootstrap-defaults" if args.defaults else "../../pmap-bootstrap-dt"
    )
    out = args.output or Path(
        "../../pmap-bootstrap-defaults/phystokv" if args.defaults else "../../pmap-bootstrap-phystokv"
    )
    out.mkdir(exist_ok=True, parents=True)
    words, decoded, source = bind(KC(args.kernel))
    save(out / "source.json", source)
    save(
        out / "experiment.json",
        dict(
            hypothesis="own same-active libsptm raw rows produce real translations and returns, allowing ordinary PVH allocation publication until the first actual unsupported memory/cache/CPU dependency",
            expected="pp_attr and PVH pointers derive from own translation-row producer; full ordered effects and known CPU agree",
            reject="successful translation/zero services, fabricated backing/CPU inputs, target RAM/frame/keys imported into C, or origins promoted to known",
            old_guest_or_C_reexecuted=0,
            raw_input_changed=False,
            defaults=args.defaults,
            source_tree_bytes=4028 if args.defaults else 684,
        ),
    )
    ip, op = out / "input.json.gz", out / "own-input.json.gz"
    if not ip.exists():
        original_input, own_input = inputs(parent, out, defaults=args.defaults)
        compressed(ip, original_input)
        compressed(op, own_input)
    original_input, own_input = load(ip), load(op)
    assert original_input["tree_size"] == own_input["tree_size"] == (4028 if args.defaults else 684)
    target = out / (NAME + "-target.json.gz")
    if not target.exists():
        compressed(target, group.original(original_input, words, decoded))
    t = load(target)
    if args.targets_only:
        print(
            dict(
                words=t["instructions"],
                stop=hex(t["stop"]),
                strict=t["strict"],
                frame=t["frame"],
                pending=t["pending"],
                tail=t["trace"][-20:],
            )
        )
        return
    co = out / args.reference_name
    co.mkdir(exist_ok=True)
    cp = co / (NAME + "-C.json.gz")
    if not cp.exists():
        compressed(cp, reference(build_library(co), own_input, words))
    row = compare(own_input, t, load(cp), co / "difference.json")
    result = dict(
        status="PASS_PMAP_ACTIVE_PHYSTOKV_TO_REAL_ZERO_BACKING_DEPENDENCY",
        row=row,
        old_guest_or_C_reexecuted=0,
        target_RAM_Frame_or_keys_imported_into_C=False,
        same_active_CPU_context=True,
        raw_input_changed=False,
        defaults=args.defaults,
        changed_tree_from_baseline=args.defaults,
        next_dependency="actual first zero STP7FC0C20 at translatedVA FFFFFE0040200000 lacks own output backing; total requested344064B",
    )
    save(co / "checks.json", result)
    print(result)


if __name__ == "__main__":
    main()
