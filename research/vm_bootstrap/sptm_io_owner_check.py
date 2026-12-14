"""Continue J717AP's first I/O descriptor on each actor's produced page tables."""
from __future__ import annotations

import argparse
import ctypes as C
from pathlib import Path

import sptm_entry_sprr_source as source
import sptm_io_records_check as records
from sptm_entry_tables_check import walk
from vnode_reference_check import Bus, U, compressed, load, save

io = records.io
stacks, f, A = io.stacks, io.f, io.A
OUT = io.inventory.ROOT / "io-owner"
REQUEST, ALLOCATE, PUBLISH, CALLBACK = records.END, io.ALLOC, 0x8D6CC, 0x8E56C
ROOT_LOOKUP, NODE_RETURN = 0x7A604, 0x7A630
STAGES = (("request", REQUEST, ALLOCATE), ("allocate", ALLOCATE, PUBLISH),
          ("publish", PUBLISH, CALLBACK), ("first-record", CALLBACK, ROOT_LOOKUP),
          ("find-node", ROOT_LOOKUP, NODE_RETURN))


class GuardedReads:
    """The two read-only projections already produced by the guarded boot CPU."""

    def __init__(self, saved):
        self.saved = saved
        guard = saved["post_guard"]
        assert guard["source"]["context"] == guard["backend"]["context"] == "SPTM"
        assert guard["source_pin"] == saved["source_pin"] == source.PIN
        self.status = saved["guarded_slots"]["GXF_STATUS_EL1"]
        self.host = source.RuntimeArchInputs(registers=dict(guard["host_registers"]),
            provenance="retained m1n1 software host after guarded entry")

    def read(self, d, pc, word):
        # These are the exact MRS words already bound at 75378 and 75380.
        # The current PC and its memory translation must belong to this actor.
        offset = pc - f.base(d.c)
        pa, path = stacks.live.translate(d, pc)
        raw = d.main_reader.read(pa, 4)
        assert raw == d.main_words[pc] and int.from_bytes(raw, "little") == word
        if offset in (0x8E520, 0x8D6A0, 0x8D804, 0x8DD1C, 0x8DA90) and word == 0xD53EF808:
            name, value = "GXF_STATUS_EL1", self.status
            origin = "guarded_slots.GXF_STATUS_EL1"
        elif offset in (0x8E528, 0x8D6A8, 0x8D80C, 0x8DD24, 0x8DA98) and word == 0xD53EFB28:
            name, value = "TPIDR_GL2", self.host.event("mrs", "SCXTNUM_EL1", 0)
            origin = "6B838 -> post_guard.host_registers.SCXTNUM_EL1"
        else:
            raise ValueError((hex(offset), hex(word)))
        assert value is not None
        d.cpu.reg_write(f.rid(word & 31), value)
        d.cpu.reg_write(A.UC_ARM64_REG_PC, pc + 4)
        d.pac_fetches.append(dict(pc=pc, physical=pa, word=raw.hex(), path=path))
        return dict(pc=pc, kind=12, word=word, operand=word, source_register=name, value=value,
                    physical=pa, path=path, origin=origin, known=True, source_pin=source.PIN,
                    shared_software_register_model=True, native_hardware_completion=False)

    def carry(self, data):
        result = io.carry(self.saved, data, self.saved["explicit_defaults_input_at_8A004"])
        prior = self.saved["post_guard"]
        result["post_guard"] = dict(prior, host_events=prior["host_events"] + self.host.events)
        return result


def reference(case, saved, start, end, co, bank):
    if start in (ALLOCATE, ROOT_LOOKUP):
        return io.reference(case, saved, start, end, co)
    unit = {REQUEST: "io_owner", PUBLISH: "io_owner_publish", CALLBACK: "io_owner_first"}[start]
    lib = io.inventory.build(co, (unit,))
    fn = getattr(lib, f"vm_sptm_{unit}_reference")
    state = C.POINTER(stacks.serial.State)
    result = stacks.serial.prior.Result
    fn.argtypes = [C.POINTER(Bus), U, U, state, U, C.POINTER(result), state]
    fn.restype = C.c_int
    return stacks.reference(case, saved, start, end, fn, result_type=result,
                            register_read=bank.read, pointer_action=io.pointer_action)


def fixture(parent, out, name):
    case = load(parent / "input.json.gz")
    if name == "request":
        case["helper_ranges"] += [[REQUEST, 0x8A3F8], [0x8E4C0, CALLBACK + 4],
                                  [0x8D674, 0x8D78C]]
    if name == "first-record":
        case["helper_ranges"] += [[0x7A5A8, ROOT_LOOKUP], [0x8D7E0, 0x8D888],
                                  [0x8DD0C, 0x8DD80]]
    if name == "find-node":
        case["helper_ranges"] += [[ROOT_LOOKUP, NODE_RETURN], [0x722F4, 0x72440]]
    case["context_scope"] = "J717AP first I/O descriptor " + name
    path = out / "input.json.gz"
    if not path.exists():
        compressed(path, case)
    assert case == load(path)
    return case


def check(case, parent, target, own, start, end):
    assert not own["errors"], own["errors"][:2]
    report = stacks.init.cpu.compare_state(target, own)
    base, frame = f.base(case), target["frame"]
    assert not target["strict"] and target["stop"] == base + end
    for key in ("post_guard", "guarded_slots", "control_slots"):
        assert target[key] == own[key]
    report.update(status="PASS", actual_main=True, shared_software_register_model=True,
                  explicit_defaults_input_at_8A004=own["explicit_defaults_input_at_8A004"],
                  inherited_ADT=own["inherited_ADT"], SIMD_comparison=False)

    def access(offset, mode):
        row, = [(addr, int.from_bytes(bytes.fromhex(data), "little"))
                for op, pc, addr, _, data in target["accesses"]
                if pc == base + offset and op == mode]
        return row

    slot = base + 0x593E8 + 32
    if start == REQUEST:
        host = own["post_guard"]["host_registers"]
        assert access(0x8E50C, "w") == (slot, 1)
        assert access(0x8E514, "w") == (slot + 8, base + 0x5B5D0)
        owner = (host["SCXTNUM_EL1"] + 0x418, 2)
        assert access(0x8E530, "w") == access(0x8D6AC, "r") == owner
        reads = [e["source_register"] for e in own["architecture_events"] if e["kind"] == 12]
        assert reads == ["GXF_STATUS_EL1", "TPIDR_GL2"] * 2
        entries = access(0x8E534, "r")[1]
        stride = access(0x8E538, "r")[1]
        assert entries * stride == 312
        assert frame["x"][:3] == [10, 1, 2] and frame["x"][30] == base + PUBLISH
        report.update(outcome="owner page requested", owner_field=owner[1],
                      descriptor_bytes=entries * stride, allocator_args=frame["x"][:3])
    elif start == ALLOCATE:
        result = own["result"]
        assert result["returned"] and result["physical"] == frame["x"][0]
        assert access(0x87544, "w")[1] == 10
        assert access(0x875C0, "r")[0] == base + 0x5BB57 + 10 * 0x38
        report.update(outcome="kind 10 page allocated", page=hex(result["physical"]),
                      metadata=hex(result["last_metadata"]))
    elif start == PUBLISH:
        allocation = load(parent / "target.json.gz")
        pa = allocation["frame"]["x"][0]
        metadata, = [va for op, pc, va, _, _ in allocation["accesses"]
                     if op == "w" and pc == base + 0x87544]
        assert access(0x8D6F4, "w") == (metadata + 4, 1)
        assert access(0x8E550, "w") == (slot + 16, frame["x"][0])
        assert access(0x8E554, "w") == (slot + 24, 0)
        assert access(0x8E564, "r") == (base + 0x5B5D8, frame["x"][8])
        assert frame["x"][17] == 0xA51F
        for actor in (target, own):
            reader = stacks.init.cpu.backing(case, actor)
            try:
                root = actor["software_cpu_bank_after"]["ttbr1_el1"]
                translated, _ = walk(reader, root, frame["x"][0])
                assert translated == pa
            finally:
                reader.close()
        report.update(outcome="owner page published, callback pending", page=hex(pa),
                      virtual=hex(frame["x"][0]), slot=hex(slot), owner_index=1)
    elif start == CALLBACK:
        before = load(parent / "target.json.gz")["frame"]
        page = before["x"][0]
        callback, = [e for e in own["architecture_events"] if e["kind"] == 23]
        assert callback["operand"] == before["x"][8] and callback["modifier"] == before["x"][17]
        assert callback["value"] == base + 0x7A5A8 and callback["return_pc"] == base + 0x8E570
        returns = [e["value"] - base for e in own["architecture_events"] if e["kind"] == 18]
        assert returns == [0x7A5D0, 0x7A5D4]
        assert access(0x8D864, "w") == (page, 1)
        assert access(0x8D868, "w") == (page + 8, base + 0x7EC8)
        assert access(0x8D870, "w") == (slot + 24, 1)
        assert access(0x7A5D8, "w") == (base + 0x58AB0, page)
        assert access(0x7A5DC, "w") == (page + 0x132, 0)
        assert access(0x7A5E0, "w") == (page + 0x110, 0)
        reader = stacks.init.cpu.backing(case, own)
        try:
            root = own["software_cpu_bank_after"]["ttbr1_el1"]
            pa, _ = walk(reader, root, base + 0x7EC8)
            assert reader.read(pa, 5) == b"SART\0"
        finally:
            reader.close()
        report.update(outcome="SART record published, DT root call pending", records=1,
                      callback=hex(callback["value"]), first_record=hex(page))
    else:
        address, arm_io = access(0x723C0, "w")
        assert address == frame["sp"] + 0x30 and arm_io
        assert frame["x"][20] == base + 0x80DA
        report.update(outcome="arm-io/sart-ans lookup returned", arm_io=hex(arm_io),
                      lookup_w0=frame["x"][0] & 0xFFFFFFFF)
    return report


def run(args):
    parent = args.parent
    for name, start, end in STAGES:
        out = args.output / name
        co = out / args.reference_name
        co.mkdir(parents=True, exist_ok=True)
        if (co / "checks.json").exists():
            parent = out
            continue
        case = fixture(parent, out, name)
        target, own = out / "target.json.gz", co / "C.json.gz"
        if not target.exists():
            saved = load(parent / "target.json.gz")
            assert saved["stop"] == f.base(case) + start
            bank = GuardedReads(saved)
            execute = io.original if start in (CALLBACK, ROOT_LOOKUP) else stacks.original
            data = execute(case, saved, start, end, register_read=bank.read)
            compressed(target, bank.carry(data))
            print("original", name, data["instructions"], len(data["accesses"]),
                  hex(data["stop"]), data["strict"], flush=True)
            assert data["stop"] == f.base(case) + end
        if not args.targets_only:
            if not own.exists():
                previous = "C-v1" if start == REQUEST else args.reference_name
                saved = load(parent / previous / "C.json.gz")
                assert saved["result"]["stop"] == f.base(case) + start
                bank = GuardedReads(saved)
                data = reference(case, saved, start, end, co, bank)
                compressed(own, bank.carry(data))
            report = check(case, parent, load(target), load(own), start, end)
            save(co / "checks.json", report)
            print("matched", name, report["instructions"], report["accesses"],
                  report["outcome"], flush=True)
        parent = out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=records.OUT)
    parser.add_argument("--output", type=Path, default=OUT)
    parser.add_argument("--reference-name", default="C-v1")
    parser.add_argument("--targets-only", action="store_true")
    run(parser.parse_args())


if __name__ == "__main__":
    main()
