"""Resume pmap on its own stack after the cold XNU boot-thread publishers."""

from __future__ import annotations

import argparse
import ctypes as C
import struct
import sys
from pathlib import Path

import pmap_bootstrap_zero_check as zero
import pmap_bootstrap_phystokv_check as phys
from pmap_bootstrap_phystokv_check import B, KC, load, save, compressed, memory, pte, group
from zone_submap_producer_check import blocks

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from research.sptm_startup_memory.device_tree import project_template

ENTRY = B + 0x814CC1C
DAIF = B + 0x8726880
CPU, THREAD, TEMPLATE = B + 0xAB4C630, B + 0xAC15D88, B + 0x79D3488
NAME = "active-thread-to-kvtophys"
PUBLISH = {
    B + 0x7FC5A44: (0xD518D080, "tpidr_el1"),
    B + 0x7FC5A54: (0xD51BD042, "tpidr_el0"),
    B + 0x7FC5A5C: (0xD51BD061, "tpidrro_el0"),
}


def bind(k, q, out):
    receipt = out / "cold-windows.json"
    if not receipt.exists():
        prior = load(q / "typed-thread-inventory/source.json")
        save(
            receipt,
            dict(
                declarations=prior["declarations"],
                functions=[f for f in prior["functions"] if f["name"] != "zalloc_permanent"],
            ),
        )
    prior = load(receipt)
    code = {}
    decoded = {}
    for f in prior["functions"]:
        for address, raw, mnemonic, args in f["words"]:
            pc = int(address, 16)
            code[pc] = k.word(pc)[0]
            assert code[pc] == bytes.fromhex(raw)
            decoded[pc] = (mnemonic, args)
    data = pte.data
    cs = data.Cs(data.CS_ARCH_ARM64, data.CS_MODE_ARM)
    for start, end in [
        (0x814CC1C, 0x814CC48),
        (0x814ECB0, 0x814ED98),
        (0x8726880, 0x87268B0),
        (0x8726990, 0x8726C8C),
        (0x87274C4, 0x87274D8),
    ]:
        for pc in range(B + start, B + end, 4):
            code[pc] = k.word(pc)[0]
            op = next(cs.disasm(code[pc], pc))
            decoded[pc] = (op.mnemonic, op.op_str)
    save(
        out / "source.json",
        dict(
            build="21G93",
            entry=hex(ENTRY),
            words=[[p, b.hex(), *decoded[p]] for p, b in sorted(code.items())],
            declarations=prior["declarations"],
            public_source=[
                "osfmk/arm/arm_init.c:364,435-460",
                "osfmk/arm64/sptm/pmap/pmap_data.c:2083-2125",
            ],
        ),
    )
    return code, decoded, prior["declarations"]


def system(bank):
    def step(machine, pc, op, word, events):
        if pc in PUBLISH:
            expected, name = PUBLISH[pc]
            assert op == "msr" and word == expected
            bank[name] = machine.reg_read(pte.data.raw_oracle.GPR[word & 31])
            events.append(dict(kind="msr", pc=pc, word=word, register=name, value=bank[name]))
            return True
        if pc == DAIF:
            assert op == "mrs" and word == 0xD53B4222
            events.append(dict(kind="daif", pc=pc, operand=word, known=False))
            return False
        assert pc in (ENTRY, B + 0x814ECCC) and op == "mrs" and word == 0xD538D088
        value = bank["tpidr_el1"]
        machine.reg_write(pte.ar.UC_ARM64_REG_X8, value)
        events.append(dict(kind=8, pc=pc, operand=word, known=True, value=value))
        return True

    return step


def read(cells, a, n):
    return bytes(cells[a + j] for j in range(n))


def resume(parent, declarations, own):
    stem = zero.NAME
    if own:
        endpoint = load(parent / "C-v1" / (stem + "-C.json.gz"))
        c = load(parent / "own-input.json.gz")
        z = endpoint["state"]
        f = z["cpu"]
        c.update(
            registers=f["x"],
            sp=f["sp"],
            initial_nzcv=f["nzcv"] << 28,
            initial_q=struct.pack("<64Q", *f["q"]).hex(),
            origin=z["origin"],
            known_mask=f["known_mask"],
            nzcv_known=f["nzcv_known"],
            q_known=f["q_known"],
            q_known_mask=z["q_known_mask"],
            unknown_memory=endpoint["unknown_memory"],
        )
        assert all(
            not any(lo <= a < hi for lo, hi in c["private_ranges"])
            for m, pc, a, *_ in endpoint["accesses"]
            if m == "w"
        )
    else:
        endpoint = load(parent / (stem + "-target.json.gz"))
        c = load(parent / "input.json.gz")
        f = endpoint["strict_before_frame"]
        c.update(registers=f["x"], sp=f["sp"], initial_q=f["q"], initial_nzcv=f["nzcv"] << 28)
    assert endpoint["strict"] == [[3, ENTRY, 0xD538D088, 0]]
    assert "tpidr_el1" not in c["architecture"]
    c.update(name=NAME, entry=ENTRY, stop_pc=B + 0x8141BE4)
    cells = memory(endpoint["blocks"])
    for d in declarations:
        address = int(d["address"], 16)
        for a, v in enumerate(bytes.fromhex(d["data"]), address):
            assert cells.setdefault(a, v) == v, hex(a)
    c["blocks"] = blocks(cells)
    return c


def cold_start(c):
    # Separate cold-call ABI. The sleeping pmap frame and its stack stay live.
    temp_sp = 0x7E7F00
    helper = dict(
        c,
        sp=temp_sp,
        registers=[0x100 + i for i in range(30)] + [0x7FFF8E00],
        initial_q="a5" * 512,
        initial_nzcv=0,
    )
    cells = memory(c["blocks"])
    assert all(a not in cells for a in range(temp_sp - 16, temp_sp))
    helper["blocks"] = c["blocks"] + [dict(address=temp_sp - 16, data="cc" * 16)]
    return helper


def publish_original(c, w, d, out):
    helper = cold_start(c)
    temp_sp = helper["sp"]
    bank = {}
    phases = []
    for start, end in ((0x814F730, 0x814F818), (0x814F998, 0x814F9A4), (0x814F9FC, 0x814FA50)):
        if start == 0x814F998:
            helper["registers"][8] = int.from_bytes(
                read(memory(helper["blocks"]), B + 0x7A78DB8, 4), "little"
            )
        helper.update(entry=B + start, stop_pc=B + end)
        target = group.original(helper, w, d, system=system(bank))
        assert target["stop"] == B + end and target["status"] == 0, target["strict"]
        f = target["frame"]
        helper.update(
            blocks=target["blocks"],
            registers=f["x"].copy(),
            sp=f["sp"],
            initial_q=f["q"],
            initial_nzcv=f["nzcv"] << 28,
        )
        phases.append(
            {
                key: target[key]
                for key in (
                    "instructions",
                    "initial_frame",
                    "frame",
                    "accesses",
                    "architecture_events",
                    "trace",
                )
            }
        )
    assert f["sp"] == temp_sp and bank["tpidr_el1"] == THREAD
    c["blocks"] = [b for b in helper["blocks"] if b["address"] != temp_sp - 16]
    c["architecture"].update(bank)
    compressed(out / "publisher-target.json.gz", phases)


def source_limits(c, firmware, out):
    """Contrast the boot-thread ABI with the unmodified J717AP CPU inputs."""
    _, _, nodes = project_template(firmware.read_bytes())
    rows = []
    for path, props in nodes.items():
        if path.startswith("/device-tree/cpus/") and "reg" in props:
            rows.append(
                dict(
                    path=path,
                    reg=int.from_bytes(props["reg"], "little"),
                    state=props["state"].rstrip(b"\0").decode("ascii"),
                )
            )
    assert len(rows) == 10 and all(row["state"] == "waiting" for row in rows)
    cells = memory(c["blocks"])
    boot_va, boot_pa, mem_size = struct.unpack("<QQQ", read(cells, B + 0x79D89F0, 24))
    static = B + 0xAB4B010
    assert static < boot_va
    assert B + 0x7A65260 not in cells
    save(
        out / "source-limits.json",
        dict(
            template=str(firmware),
            cpu_nodes=rows,
            running_nodes=[r["path"] for r in rows if r["state"] == "running"],
            topology_boot_cpu_published=False,
            master_cpu_source="cold image, explicit CPU0",
            software_BootArgs=dict(
                virtBase=hex(boot_va), physBase=hex(boot_pa), memSize=hex(mem_size)
            ),
            static_percpu_va=hex(static),
            covered_by_BootArgs_linear_interval=False,
            cpu_entries_window="814F9A4..814F9FC pending",
            native_boot_admission=False,
        ),
    )


def publication_trace(q, out):
    # Only the three public cold windows of the earlier C execution are
    # inputs to the ordered-read proof. The current helper has its own stack.
    cache = out / "publisher-public-C.json.gz"
    if cache.exists():
        return load(cache)
    prior = load(q / "typed-thread-inventory/thread-publication.json.gz")
    assert prior["check"]["status"] == "PASS"
    start = next(i for i, r in enumerate(prior["trace"]) if r["pc"] == B + 0x814F738)
    result = []
    for r in prior["trace"][start:]:
        if r["address"] < B:
            continue
        mode = {"load": "r", "store": "w"}[r["op"]]
        n = r["width"]
        raw = r["value"].to_bytes(n, "little")
        for j in range(0, n, 8):
            result.append([mode, r["pc"], r["address"] + j, min(n - j, 8), raw[j : j + 8].hex()])
    compressed(cache, result)
    return result


def publish_reference(lib, c, tc, out, trace):
    cold = memory(c["blocks"])
    # Keep the ordered C trace as a separate witness. The active recipient
    # consumes the two readable implementations' freshly computed objects.
    witness = dict(blocks=c["blocks"])
    phys.asid.replay_read_proof(witness, trace)
    phases = load(out / "publisher-target.json.gz")
    observed = [row for phase in phases for row in phase["accesses"] if row[2] >= B]
    assert observed == trace
    cpu = (C.c_ubyte * 0x430).from_buffer_copy(read(cold, CPU, 0x430))
    thread = (C.c_ubyte * 0x578)()
    master = int.from_bytes(read(cold, B + 0x7A78DB8, 4), "little")
    lib.cold_cpu_data.argtypes = [C.c_void_p, C.c_void_p, C.c_uint16, phys.U]
    lib.cold_cpu_data.restype = None
    lib.ap_boot_thread.argtypes = [C.c_void_p, phys.U, C.c_void_p]
    lib.ap_boot_thread.restype = None
    lib.cold_cpu_data(cpu, read(cold, B + 0x700E7F0, 16), master, THREAD)
    lib.ap_boot_thread(read(cold, TEMPLATE, 0x578), CPU, thread)
    publication = int.from_bytes(read(cold, B + 0xAB2C7F0, 8), "little")
    for address, data in (
        (CPU, bytes(cpu)),
        (THREAD, bytes(thread)),
        (TEMPLATE + 0x2F8, bytes(16)),
        (publication, struct.pack("<Q", THREAD)),
    ):
        cold.update(enumerate(data, address))
    assert cold == memory(witness["blocks"])
    c["blocks"] = blocks(cold)
    bank = dict(
        tpidr_el1=THREAD,
        tpidr_el0=int.from_bytes(cpu[0x428:0x430], "little"),
        tpidrro_el0=int.from_bytes(thread[0x130:0x138], "little"),
    )
    assert bank == {
        e["register"]: e["value"] for e in phases[-1]["architecture_events"] if e["kind"] == "msr"
    }
    c["architecture"].update(bank)
    assert c["architecture"] == tc["architecture"]
    return dict(
        original_words=sum(p["instructions"] for p in phases),
        ordered_public_accesses=len(trace),
        thread=hex(THREAD),
        cpu=hex(CPU),
        cpu_number=master,
        registers=bank,
        number_source="explicit cold master_cpu image value, topology dispatch outstanding",
        complete_arm_init=False,
    )


def cpu_action(machine, c, words, events, kind, pc, operand, output):
    if kind == 8:
        assert pc in (ENTRY, B + 0x814ECCC) and operand == 0xD538D088
        output[0] = c["architecture"]["tpidr_el1"]
        events.append(dict(kind=kind, pc=pc, operand=operand, value=output[0], known=True))
        return 1
    if kind == 9:
        assert pc == DAIF and operand == 0xD53B4222
        events.append(dict(kind="daif", pc=pc, operand=operand, known=False))
        return 0
    assert (kind, pc) in ((22, B + 0x814CC40), (17, B + 0x814ECB0), (17, B + 0x8726990))
    event = pte.pac(machine, c, kind, pc, operand, output[0], words)
    events.append(event)
    output[0] = event["value"]
    return 1


def check(parent, out, version, decl, tc, target, w, trace):
    co = out / version
    co.mkdir(exist_ok=True)
    cp = co / (NAME + "-C.json.gz")
    if not cp.exists():
        lib = phys.build_library(co, extra_sources=[phys.HERE.parent / "ane_sender/typed_cold.c"])
        c = resume(parent, decl, True)
        publisher = publish_reference(lib, c, tc, out, trace)
        save(co / "publisher.json", publisher)
        compressed(co / "own-input.json.gz", c)
        compressed(cp, phys.reference(lib, c, w, system_action=cpu_action))
    c = load(co / "own-input.json.gz")
    g = load(cp)
    row = phys.compare_state(c, target, g, co / "difference.json")
    assert target["strict"] == [[3, DAIF, 0xD53B4222, 0]]
    events = g["architecture_events"]
    assert events[1]["kind"] == 22 and events[1]["value"] == B + 0x8141BE4
    assert (
        events[2]["operand"] == events[1]["value"] and events[1]["modifier"] == events[2]["modifier"]
    )
    assert read(memory(c["blocks"]), CPU + 0x2D8, 4) == b"\xff" * 4
    assert read(memory(g["blocks"]), CPU + 0x2D8, 4) == bytes(4)
    x = g["state"]["cpu"]["x"]
    assert x[0] == B + 0xAB4B010 and x[30] == B + 0x87269DC and x[0] < x[8] < x[9]
    row.update(
        publisher=load(co / "publisher.json"),
        events=len(events),
        caller_lr=hex(events[1]["value"]),
        caller_sp=hex(events[1]["modifier"]),
        percpu_va=hex(x[21]),
        translation_va=hex(x[0]),
        linear_interval=[hex(x[8]), hex(x[9])],
        stop=hex(DAIF),
        next_dependency="DAIF",
        outer_returned=False,
        native_boot_admission=False,
    )
    save(co / "checks.json", row)
    print(row)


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
    p.add_argument("--targets-only", action="store_true")
    p.add_argument("--reference-name", default="C-v2")
    args = p.parse_args()
    k = KC(args.kernel)
    for folder in ("pmap-bootstrap-phystokv", "pmap-bootstrap-defaults/phystokv"):
        parent = args.q / folder / "zero"
        out = parent / "thread"
        out.mkdir(exist_ok=True)
        w, d, decl = bind(k, args.q, out)
        tp = out / (NAME + "-target.json.gz")
        ip = out / "input.json.gz"
        if not ip.exists():
            tc = resume(parent, decl, False)
            publish_original(tc, w, d, out)
            compressed(ip, tc)
        tc = load(ip)
        source_limits(tc, args.kernel.parents[2] / "DeviceTree.j717ap.im4p.payload", out)
        if not tp.exists():
            compressed(tp, group.original(tc, w, d, system=system(tc["architecture"])))
        target = load(tp)
        print(
            folder,
            dict(
                words=target["instructions"],
                strict=target["strict"],
                stop=hex(target["stop"]),
                events=len(target["architecture_events"]),
                accesses=len(target["accesses"]),
            ),
        )
        if not args.targets_only:
            check(
                parent, out, args.reference_name, decl, tc, target, w, publication_trace(args.q, out)
            )


if __name__ == "__main__":
    main()
