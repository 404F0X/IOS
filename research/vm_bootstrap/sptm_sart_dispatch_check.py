"""Continue each retained first-owner actor through its real dispatcher return."""
from __future__ import annotations

import argparse
import ctypes as C
from pathlib import Path

import sptm_sart_return_check as prior
from vnode_reference_check import Action, Bus, U, compressed, load, save

io, stacks = prior.io, prior.stacks
owner = prior.parse.sart.owner
f, A = io.f, io.A
START, END = 0x8E570, 0x8A3F8
OUT = prior.OUT.parent / "dispatch"
AUTH = {"pacibsp": 17, "retab": 18, "paciza": 21, "xpaci": 24}
WORDS = {0x8E588: 0xDAC123F0, 0x8E5B4: 0xDAC123F0, 0x8EDA4: 0xDAC143E1}


class Reads(owner.GuardedReads):
    def read(self, d, pc, word):
        offset = pc - f.base(d.c)
        expected = {0x8ED34: 0xD53EF808, 0x8ED3C: 0xD53EFB28,
                    0x8E5CC: 0xD53EF808, 0x8E5D4: 0xD53EFB28}
        assert expected[offset] == word
        pa, path = stacks.live.translate(d, pc)
        raw = d.main_reader.read(pa, 4)
        assert raw == d.main_words[pc] and int.from_bytes(raw, "little") == word
        if word == 0xD53EF808:
            name, value = "GXF_STATUS_EL1", self.status
            origin = "guarded_slots.GXF_STATUS_EL1"
        else:
            name, value = "TPIDR_GL2", self.host.event("mrs", "SCXTNUM_EL1", 0)
            origin = "6B838 -> post_guard.host_registers.SCXTNUM_EL1"
        assert value is not None
        d.cpu.reg_write(f.rid(word & 31), value)
        d.cpu.reg_write(A.UC_ARM64_REG_PC, pc + 4)
        d.pac_fetches.append(dict(pc=pc, physical=pa, word=raw.hex(), path=path))
        return dict(pc=pc, kind=12, word=word, operand=word, source_register=name,
                    value=value, physical=pa, path=path, origin=origin, known=True,
                    source_pin=owner.source.PIN, shared_software_register_model=True,
                    native_hardware_completion=False)


def pointer_step(d, pc, kind, operand, modifier):
    word = int.from_bytes(d.main_words[pc], "little")
    assert WORDS[pc - f.base(d.c)] == word and modifier == 0
    register = 16 if kind == 21 else 1
    assert kind == (21 if word == 0xDAC123F0 else 24)
    d.cpu.reg_write(f.rid(register), operand)
    d.cpu.emu_start(pc, 0, count=1)
    assert d.cpu.reg_read(A.UC_ARM64_REG_PC) == pc + 4
    value = d.cpu.reg_read(f.rid(register))
    return stacks.dt.event(d, pc, kind, operand, modifier, value)


def original(case, saved, bank):
    d = stacks.restore(case, saved, START)
    cpu, base = d.cpu, f.base(case)
    rows, paths, events = [], [], []
    stacks.live.track_memory(d, rows, paths)
    try:
        while (pc := cpu.reg_read(A.UC_ARM64_REG_PC)) != base + END:
            assert len(d.pac_fetches) < 1000 and pc in d.main_words, hex(pc - base)
            op, _ = d.main_decoded[pc]
            if op == "mrs":
                events.append(bank.read(d, pc, int.from_bytes(d.main_words[pc], "little")))
                continue
            if op in AUTH:
                kind = AUTH[op]
                first = 30 if kind in (17, 18) else 16 if kind == 21 else 1
                operand = cpu.reg_read(f.rid(first))
                modifier = cpu.reg_read(A.UC_ARM64_REG_SP) if first == 30 else 0
            cpu.emu_start(pc, 0, count=1)
            if op in AUTH:
                value = cpu.reg_read(A.UC_ARM64_REG_PC if kind == 18 else f.rid(first))
                events.append(stacks.dt.event(d, pc, kind, operand, modifier, value))
        frame = stacks.live.cpu_frame(cpu)
        data = stacks.snapshot(d, saved, rows, paths, events, frame["nzcv"])
        data.update(frame=frame, stop=pc, status=0, strict=[], instructions=len(d.pac_fetches))
        return data
    finally:
        d.main_reader.close()


def reference(case, saved, co, bank, tags):
    fn = io.inventory.build(co, ("sart_dispatch",)).vm_sptm_sart_dispatch_reference
    state = C.POINTER(stacks.serial.State)
    fn.argtypes = [C.POINTER(Bus), U, state, U, C.POINTER(prior.parse.Result), state]
    d = stacks.restore(case, saved, START)
    rows, paths, events, errors = [], [], [], []

    @Action
    def action(_, kind, pc, operand, value):
        try:
            modifier = value[0]
            if kind == 12:
                event = bank.read(d, pc, operand)
            elif kind in (21, 24):
                event = pointer_step(d, pc, kind, operand, modifier)
            else:
                result = stacks.dt.pauth_step(d, kind, pc, operand, modifier)
                event = stacks.dt.event(d, pc, kind, operand, modifier, result)
            events.append(event)
            value[0] = event["value"]
            return 1
        except Exception as exc:
            errors.append([hex(pc), repr(exc)])
            return 0

    bus = stacks.live.data_bus(d, rows, paths, errors, action)
    initial = stacks.live.regions.state_from(saved["final_state"], stacks.serial.State)
    result, final = prior.parse.Result(), stacks.serial.State()
    try:
        status = fn(C.byref(bus), f.base(case), C.byref(initial), tags,
                    C.byref(result), C.byref(final))
        data = stacks.snapshot(d, saved, rows, paths, events, final.nzcv)
        dump = f.main.image.vr.pl.serial
        data.update(result=dump(result), final_state=dump(final), errors=errors,
                    strict=[[status, result.stop, result.missing, result.width]] if status else [],
                    original_state_imported=False)
        return data
    finally:
        d.main_reader.close()


def carry(saved, data, bank):
    data = bank.carry(data)
    if "isolated_template" in saved:
        data.update(actual_main=False, isolated_template=saved["isolated_template"],
                    isolated_lookup_only=True)
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=prior.OUT)
    parser.add_argument("--caller", type=Path, default=owner.records.OUT)
    parser.add_argument("--output", type=Path, default=OUT)
    args = parser.parse_args()
    out, co = args.output, args.output / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    if (co / "checks.json").exists():
        print("saved SART dispatch PASS")
        return
    case = load(args.parent / "input.json.gz")
    case["helper_ranges"] += [[START, 0x8E600], [0x8ED24, 0x8EDB8], [0x8EE18, 0x8EE20]]
    case["context_scope"] = "first SART runtime-dispatch registration and original owner return"
    if not (out / "input.json.gz").exists():
        compressed(out / "input.json.gz", case)
    assert case == load(out / "input.json.gz")
    tag_path = args.caller / "C-v1/C.json.gz"
    tag_source = load(tag_path)
    assert tag_source["result"]["stop"] == f.base(case) + owner.REQUEST
    # Real BL8A3F4 gives the owner a known LR; no other tags are promoted.
    tags = tag_source["final_state"]["known_mask"] | (1 << 30)
    save(co / "saved-known-source.json", dict(source=str(tag_path), known_mask=tags,
         caller_entry=hex(f.base(case) + 0x8E4C0), LR_producer=hex(f.base(case) + 0x8A3F4),
         saved_values_imported=False))
    for own, dest in ((False, out / "target.json.gz"), (True, co / "C.json.gz")):
        if dest.exists():
            continue
        saved = load(args.parent / ("C-v1/C.json.gz" if own else "target.json.gz"))
        assert (saved["result"]["stop"] if own else saved["stop"]) == f.base(case) + START
        bank = Reads(saved)
        step = reference(case, saved, co, bank, tags) if own else original(case, saved, bank)
        compressed(dest, carry(saved, step, bank))
        print("C" if own else "original", len(step["accesses"]), flush=True)
    target, own = load(out / "target.json.gz"), load(co / "C.json.gz")
    assert not own["errors"], own["errors"][:2]
    report = stacks.init.cpu.compare_state(target, own)
    assert target["post_guard"] == own["post_guard"]
    assert own["result"]["returned"] and own["result"]["stop"] == f.base(case) + END
    events = own["architecture_events"]
    assert sum(e["kind"] == 21 for e in events) == sum(e["kind"] == 24 for e in events)
    stripped = [e for e in events if e["kind"] == 24]
    assert stripped and all(e["value"] == f.base(case) + 0x8EFC8 for e in stripped)
    writes = [(pc - f.base(case), a, int.from_bytes(bytes.fromhex(raw), "little"))
              for mode, pc, a, _, raw in own["accesses"] if mode == "w"]
    registrations = [(a, value) for pc, a, value in writes if pc == 0x8EDA8]
    context = [value for pc, _, value in writes if pc == 0x8E5DC]
    assert context == [8]
    report.update(status="PASS", dispatcher=hex(f.base(case) + 0x8EFC8),
                  publications=registrations, owner_context_after=8,
                  isolated_template_lookup="isolated_template" in target,
                  original_prefix_words_reexecuted=0, SIMD_comparison=False)
    save(co / "checks.json", report)
    print("matched", report["instructions"], report["accesses"], hex(own["result"]["stop"]), flush=True)


if __name__ == "__main__":
    main()
