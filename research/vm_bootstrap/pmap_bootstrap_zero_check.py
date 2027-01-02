"""Resume the active bzero STP with explicit software output and DC ZVA inputs."""

from __future__ import annotations

import argparse
import struct
from pathlib import Path

import pmap_bootstrap_phystokv_check as phys
import pmap_bootstrap_virtual_check as virtual
from pmap_bootstrap_phystokv_check import B, KC, load, save, compressed, memory, asid

ENTRY = B + 0x7FC0C20
END = B + 0x814CC1C
NAME = "active-bzero-ptd-to-thread"
CPU = dict(dczid_el0=4, zva_el1_allowed=True, native_observation=False)


def inputs(parent, out):
    t = load(parent / (phys.NAME + "-target.json.gz"))
    g = load(parent / "C-v2" / (phys.NAME + "-C.json.gz"))
    assert t["strict"] == g["strict"] == [[2, ENTRY, B + 0x40200000, 8]]
    tc = load(parent / "input.json.gz")
    cc = load(parent / "own-input.json.gz")
    replay = {}
    for c, state, label in ((tc, t, "target"), (cc, g, "C")):
        replay[label] = len(asid.replay_read_proof(c, [a[:5] for a in state["accesses"]]))
        c.update(entry=ENTRY, name=NAME, cpu_profile=CPU)
    f = t["strict_before_frame"]
    assert f["pc"] == ENTRY
    tc.update(registers=f["x"], sp=f["sp"], initial_q=f["q"], initial_nzcv=f["nzcv"] << 28)
    z = g["state"]
    cpu = z["cpu"]
    cc.update(
        registers=cpu["x"],
        sp=cpu["sp"],
        initial_q=struct.pack("<64Q", *cpu["q"]).hex(),
        initial_nzcv=cpu["nzcv"] << 28,
        known_mask=cpu["known_mask"],
        nzcv_known=cpu["nzcv_known"],
        q_known=cpu["q_known"],
        origin=z["origin"],
        unknown_memory=g["unknown_memory"],
    )
    retained = set(cc["retained_verified_bytes"])
    retained.update(a + j for m, pc, a, n, *_ in g["accesses"] if m == "w" for j in range(n))
    for c in (tc, cc):
        c.update(retained_verified_bytes=sorted(retained), q_known_mask=z["q_known_mask"])
        base, fill, size = c["registers"][:3]
        assert (base, fill, size) == (B + 0x40200000, 0, 0x54000)
        assert not any(base <= a < base + size for a in memory(c["blocks"]))
        c["blocks"].append(dict(address=base, data="a5" * size))
        assert "tpidr_el1" not in c["architecture"]
    save(
        out / "producer.json",
        dict(
            replay=replay,
            software_cpu=CPU,
            software_fill="a5",
            bytes=size,
            base=hex(base),
            native_boot_admission=False,
        ),
    )
    compressed(out / "input.json.gz", tc)
    compressed(out / "own-input.json.gz", cc)
    return tc, cc


def compare(out, version, c, target, words):
    co = out / version
    co.mkdir(exist_ok=True)
    cp = co / (NAME + "-C.json.gz")
    if not cp.exists():
        compressed(cp, phys.reference(phys.build_library(co), c, words))
    own = load(cp)
    row = phys.compare_state(c, target, own, co / "difference.json")
    assert target["strict"] == [[3, END, 0xD538D088, 0]]
    base, _, size = c["registers"][:3]
    events = own["architecture_events"]
    assert [e["aligned"] for e in events if e["kind"] == "dc_zva"] == list(
        range(base + 64, base + size - 64, 64)
    )
    assert events[-2]["kind"] == 18 and events[-2]["value"] == B + 0x814CB98
    cursor = base
    for mode, pc, address, n, raw, *_ in own["accesses"]:
        if mode == "w" and ENTRY <= pc <= B + 0x7FC0C68:
            assert address == cursor and raw == "00" * n
            cursor += n
    assert cursor == base + size
    cells = memory(own["blocks"])

    def value(offset, width=8):
        return int.from_bytes(bytes(cells[B + offset + j] for j in range(width)), "little")

    head = value(0xABEA870)
    count = value(0xABEA878, 4)
    assert head == c["registers"][23] and count == 0x275
    link = head + (count - 1) * 24
    assert ["w", B + 0x814CBC4, link, 8, "00" * 8, 0] in own["accesses"]
    start, end = value(0x79D88D0), value(0x79D88D8)
    assert start == c["registers"][19] + size
    assert end == start + 0x50000 == value(0x79D90E8)
    row.update(
        zero_bytes=size,
        dc_zva_lines=len(events) - 2,
        ptd_head=hex(head),
        ptd_count=count,
        last_descriptor_link=hex(link),
        reserved_pa=[hex(start), hex(end)],
        stop=hex(END),
        next_dependency="TPIDR_EL1",
        software_cpu=CPU,
        native_boot_admission=False,
    )
    save(co / "checks.json", row)
    print(row)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=Path("../../pmap-bootstrap-phystokv"))
    parser.add_argument(
        "--kernel",
        type=Path,
        default=Path(
            "../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload"
        ),
    )
    parser.add_argument("--targets-only", action="store_true")
    parser.add_argument("--reference-name", default="C-v1")
    args = parser.parse_args()
    out = args.parent / "zero"
    out.mkdir(exist_ok=True)
    words, decoded, source = phys.bind(KC(args.kernel))
    source.update(
        entry=hex(ENTRY), scope="same active clear and PTD publication, software backing and CPU"
    )
    save(out / "source.json", source)
    tp = out / (NAME + "-target.json.gz")
    if not tp.exists():
        tc, cc = inputs(args.parent, out)
        compressed(tp, virtual.original(tc, words, decoded))
    t = load(tp)
    print(
        dict(
            words=t["instructions"],
            stop=hex(t["stop"]),
            strict=t["strict"],
            events=len(t["architecture_events"]),
            tail=t["architecture_events"][-1:],
            accesses=len(t["accesses"]),
        )
    )
    if not args.targets_only:
        compare(out, args.reference_name, load(out / "own-input.json.gz"), t, words)


if __name__ == "__main__":
    main()
