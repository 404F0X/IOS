"""Resume retained760F0 with an explicitly declared function-ABI counter.

No counter default exists. The counter is an external software input, not a
native sample; each actor retains its own RAM, PAC keys and actual saved frame.
"""
from __future__ import annotations

import argparse
import copy
import ctypes as C
from pathlib import Path

import sptm_boot_args_state_check as constructor
from vnode_reference_check import Action, Bus, U, compressed, load, save

io, stacks, f, A = constructor.io, constructor.stacks, constructor.f, constructor.A
START, END, WORD = 0x760F0, 0x75D54, 0xD53BE0C9
PADDING = ((0x3C, 0x40), (0x6C, 0xC0), (0xC1, 0xC4), (0xD4, 0xD8),
           (0x12C, 0x130), (0x144, 0x148), (0x15C, 0x180))
SAVED = (24, 23, 22, 21, 20, 19, 29, 30)


class EntryTags(C.Structure):
    _fields_ = [("entry_sp", U), ("entry_known_mask", U), ("entry_sp_known", C.c_uint)]


class Counter(constructor.Reads):
    def __init__(self, saved, value):
        super().__init__(saved)
        self.counter = value

    def read(self, d, pc, word):
        assert pc == f.base(d.c) + START and word == WORD
        pa, path = stacks.live.translate(d, pc)
        raw = d.main_reader.read(pa, 4)
        assert raw == d.main_words[pc] and int.from_bytes(raw, "little") == WORD
        assert self.counter is not None
        d.cpu.reg_write(f.rid(9), self.counter)
        d.cpu.reg_write(A.UC_ARM64_REG_PC, pc + 4)
        d.pac_fetches.append(dict(pc=pc, physical=pa, word=raw.hex(), path=path))
        return dict(pc=pc, kind=12, word=word, operand=word,
                    source_register="CNTVCTSS_EL0", value=self.counter,
                    physical=pa, path=path, known=True,
                    origin="explicit function-ABI external counter input",
                    native_hardware_completion=False, native_counter_sample=False)


def original(case, saved, counter):
    d = stacks.restore(case, saved, START)
    cpu, base = d.cpu, f.base(case)
    rows, paths, events = [], [], []
    stacks.live.track_memory(d, rows, paths)
    bank = Counter(saved, counter)
    try:
        while (pc := cpu.reg_read(A.UC_ARM64_REG_PC)) != base + END:
            assert base + START <= pc <= base + 0x76108
            op, _ = d.main_decoded[pc]
            if op == "mrs":
                events.append(bank.read(d, pc, int.from_bytes(d.main_words[pc], "little")))
                continue
            if op == "retab":
                lr, sp = cpu.reg_read(f.rid(30)), cpu.reg_read(A.UC_ARM64_REG_SP)
            cpu.emu_start(pc, 0, count=1)
            if op == "retab":
                events.append(stacks.dt.event(d, pc, 18, lr, sp,
                                             cpu.reg_read(A.UC_ARM64_REG_PC)))
        frame = stacks.live.cpu_frame(cpu)
        data = stacks.snapshot(d, saved, rows, paths, events, frame["nzcv"])
        data.update(frame=frame, stop=pc, status=0, strict=[],
                    instructions=len(d.pac_fetches))
        return constructor.carry(saved, data, bank)
    finally:
        d.main_reader.close()


def reference(case, saved, tags, counter, fn):
    d = stacks.restore(case, saved, START)
    rows, paths, events, errors = [], [], [], []
    bank = Counter(saved, counter)

    @Action
    def action(_, kind, pc, operand, value):
        try:
            if kind == 12:
                assert pc == f.base(case) + START and operand == WORD
                if counter is None:
                    events.append(dict(pc=pc, kind=kind, word=operand, known=False,
                                       origin="no external counter provider"))
                    return 0
                event = bank.read(d, pc, operand)
            else:
                assert kind == 18 and pc == f.base(case) + 0x76108
                modifier = value[0]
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
    result, final = constructor.dispatch.prior.parse.Result(), stacks.serial.State()
    try:
        status = fn(C.byref(bus), f.base(case), C.byref(initial), C.byref(tags),
                    C.byref(result), C.byref(final))
        data = stacks.snapshot(d, saved, rows, paths, events, final.nzcv)
        dump = f.main.image.vr.pl.serial
        data.update(result=dump(result), final_state=dump(final), errors=errors,
                    strict=[[status, result.stop, result.missing, result.width]] if status else [],
                    original_state_imported=False)
        return constructor.carry(saved, data, bank)
    finally:
        d.main_reader.close()


def metadata(entry, checkpoint):
    state, current = entry["final_state"], checkpoint["final_state"]
    assert state["sp_known"] and current["sp_known"]
    assert current["sp"] + 64 == state["sp"]
    return EntryTags(state["sp"], state["known_mask"], state["sp_known"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=constructor.OUT)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--counter", required=True, type=lambda value: int(value, 0))
    args = parser.parse_args()
    assert 0 <= args.counter <= f.M
    out = args.output or args.parent / "tail"
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    case = copy.deepcopy(load(args.parent / "input.json.gz"))
    case["constructor_tail_ABI"] = dict(entry=START, end=END,
        counter=args.counter, counter_source="explicit external function-ABI input",
        native_counter_sample=False, main_caller_connected=False)
    ip = out / "input.json.gz"
    if not ip.exists():
        compressed(ip, case)
    assert load(ip) == case
    save(out / "experiment.json", dict(
        hypothesis="actual retained frame restores and authenticates after one explicit counter read",
        expected="seven actual words, one timer store, four LDP, RETAB75D54; own typed tags restored",
        reject="default/native counter claim, frame/value/signature patch, ancestor replay or main handoff"))
    base = f.base(case)
    parent_target = load(args.parent / "target.json.gz")
    parent_c = load(args.parent / "C-v1/C.json.gz")
    entry_target = load(args.parent / "original-input-state.json.gz")
    entry_c = load(args.parent / "C-v1/input-state.json.gz")
    assert parent_target["stop"] == parent_c["result"]["stop"] == base + START
    assert entry_target["frame"]["sp"] == parent_target["frame"]["sp"] + 64
    tags = metadata(entry_c, parent_c)
    save(co / "saved-known-source.json", dict(
        source=str(args.parent / "C-v1/input-state.json.gz"),
        entry_sp=hex(tags.entry_sp), entry_known_mask=hex(tags.entry_known_mask),
        saved_registers=list(SAVED), saved_LR_producer="actual BL75D50 then PACIBSP75E24",
        frame_values_imported=False, signatures_patched=False))
    save(out / "source.json", dict(parent=str(args.parent),
        original_input=str(args.parent / "original-input-state.json.gz"),
        original_frame_source="own retained Unicorn frame and own saved RAM",
        C_input=str(args.parent / "C-v1/input-state.json.gz"),
        external_counter=hex(args.counter), native_counter_sample=False,
        words=[[i.address, i.bytes.hex(), i.mnemonic, i.op_str]
               for i in constructor.instructions() if START <= i.address <= 0x76108],
        original_prefix_words_reexecuted=0))
    fn = io.inventory.build(co, ("boot_args_state", "shared_export_relocated", "io_ranges",
                               "debug_header", "physical_record_va")).vm_sptm_boot_args_tail_reference
    state = C.POINTER(stacks.serial.State)
    fn.argtypes = [C.POINTER(Bus), U, state, C.POINTER(EntryTags),
                   C.POINTER(constructor.dispatch.prior.parse.Result), state]
    negative = reference(case, parent_c, tags, None, fn)
    assert not negative["errors"] and not negative["accesses"]
    assert negative["final_state"] == parent_c["final_state"]
    nr = negative["result"]
    assert nr["status"] == 3 and nr["stop"] == base + START
    assert nr["missing"] == WORD and not nr["returned"]
    save(co / "missing-provider.json", dict(result=nr, unchanged_CPU=True,
        accesses=0, counter_default=False))
    tp, cp = out / "target.json.gz", co / "C.json.gz"
    if not tp.exists():
        compressed(out / "input-state.json.gz", parent_target)
        compressed(tp, original(case, parent_target, args.counter))
    if not cp.exists():
        compressed(co / "input-state.json.gz", parent_c)
        compressed(cp, reference(case, parent_c, tags, args.counter, fn))
    target, own = load(tp), load(cp)
    assert not own["errors"], own["errors"]
    report = stacks.init.cpu.compare_state(target, own)
    assert own["result"]["returned"] and own["result"]["stop"] == base + END
    assert report["instructions"] == 7 and report["accesses"] == 9
    assert report["architecture_events"] == 2
    mask = sum(1 << n for n in SAVED if n != 30)
    assert own["final_state"]["known_mask"] & mask == tags.entry_known_mask & mask
    assert own["final_state"]["known_mask"] >> 30 & 1
    for n in SAVED[:-1]:
        assert target["frame"]["x"][n] == entry_target["frame"]["x"][n]
        assert own["final_state"]["x"][n] == entry_c["final_state"]["x"][n]
    assert own["final_state"]["sp"] == tags.entry_sp
    assert target["frame"]["sp"] == entry_target["frame"]["sp"]
    before_t, before_c = constructor.fields(case, parent_target), constructor.fields(case, parent_c)
    after_t, after_c = constructor.fields(case, target), constructor.fields(case, own)
    assert after_t == after_c
    raw_before, raw_after = bytes.fromhex(before_t["bytes"]), bytes.fromhex(after_t["bytes"])
    assert before_t["bytes"] == before_c["bytes"]
    assert raw_after[:0x180] == raw_before[:0x180]
    assert raw_after[0x180:0x188] == args.counter.to_bytes(8, "little")
    assert after_t["stores"] == [dict(pc=hex(base + 0x760F4), offset="0x180", width=8,
                                      value=args.counter.to_bytes(8, "little").hex())]
    for key in ("post_guard", "guarded_slots", "control_slots", "standard_pauth_keys",
                "software_cpu_bank_after"):
        assert target[key] == own[key] == parent_target[key] == parent_c[key]
    padding = [dict(start=hex(lo), end=hex(hi), bytes=raw_after[lo:hi].hex(),
                    unchanged=True) for lo, hi in PADDING]
    save(out / "fields.json", dict(after_t, external_counter=hex(args.counter),
         padding=padding, padding_semantics="retained raw bytes; no initialized-value claim"))
    report.update(status="PASS_CONSTRUCTOR_TAIL_ABI", function_ABI=True,
        main_caller_connected=False, native_counter_sample=False, external_counter=hex(args.counter),
        timer_field="+0x180", actual_RETAB="0x76108", actual_return="0x75d54",
        padding_preserved=True, all_other_args_preserved=True,
        restored_saved_known_mask=hex(own["final_state"]["known_mask"] & mask),
        source_entry_saved_known_mask=hex(tags.entry_known_mask & mask),
        original_prefix_words_reexecuted=0, counter_provider_required=True)
    save(co / "checks.json", report)
    save(out / "checks.json", report)
    print(report["status"], report["instructions"], report["accesses"],
          report["architecture_events"], report["actual_return"], hex(args.counter), flush=True)


if __name__ == "__main__":
    main()
