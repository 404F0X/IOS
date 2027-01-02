"""Continue physical-main boot at the TPIDR and protection-control checkpoints."""
from __future__ import annotations

import argparse
from pathlib import Path

import sptm_post_guard_nxs_check as nxs
from sptm_post_guard_registers import Registers
from sptm_post_guard_domain import NXSBarrier
from vnode_reference_check import compressed, load, save

stacks, old = nxs.stacks, nxs.old
PARENT = nxs.PARENT / "nxs-continuation"
OUT = stacks.init.cpu.Q / "sptm-entry-slot-cpu/post-guard-controls"
THREAD = 0x75354
CONTROL = (0x75508, 0x75634)
SPECIAL = {0x75378: "GXF_STATUS_EL1", 0x75394: "GXF_STATUS_EL1", 0x754D8: "GXF_STATUS_EL1",
           0x75628: "CURRENTEL", 0x75760: "S3_6_C15_C8_5", 0x75764: "PMCR1_GL1",
           0x6B8C4: "VBAR_GL1"}
TP_READS = (0x7577C, 0x7578C, 0x758D8)
GL_READS = (0x75380, 0x7539C, 0x754E0)


class Segment:
    def __init__(self, parent, start):
        self.parent, self.start = parent, start
        self.allow_init = start in CONTROL
        self.barriers = []

    def restore(self, case, saved, own, d, out, events):
        self.d, self.base, self.events = d, stacks.f.base(case), events
        filename = "C-v1/C.json.gz" if own else "target.json.gz"
        prefix = self.parent.parent
        provider = nxs.reconstruct(case, prefix, load(prefix / filename), own, d, out)
        self.provider = provider
        try:
            self.registers = Registers(provider, out)
            if self.allow_init:
                # Host reads are journalled by m1n1. Restore the history of the
                # TPIDR projection and source reads, without executing guest code.
                provider.host.writable.add("TPIDR_EL1")
                for event in saved["architecture_events"]:
                    for row in event.get("host_remap", []):
                        value = provider.host.event(row["kind"], row["name"], row["operand"])
                        assert value == row["value"]
                assert saved["guarded_slots"] == self.registers.snapshot()
                assert saved["control_slots"] == provider.control.state()
            assert provider.state() == saved["post_guard"]
            self.initial = provider.control.state()
            self.nxs = saved["nxs"]
            assert self.nxs["enabled"] and self.nxs["completion_receipts"]
            return provider
        except BaseException:
            provider.close()
            raise

    def snapshot(self):
        return dict(nxs=self.nxs, later_barriers=self.barriers,
                    guarded_slots=self.registers.snapshot(), control_slots=self.provider.control.state(),
                    initial_control_slots=self.initial, control_initializers_admitted=self.allow_init,
                    source_pin=self.provider.protection["source_pin"],
                    dependency="pinned sprr_init_cpu controls" if self.allow_init else "prior guest writes",
                    shared_software_register_model=True)

    def control(self, kind, pc, operand):
        d, p, offset = self.d, self.provider, pc - self.base
        cpu = d.cpu
        word = int.from_bytes(d.main_words[pc], "little")
        if offset in (0x768E4, 0x76934):
            assert self.allow_init and self.events[-1]["pc"] == pc - 4
            barrier = NXSBarrier(d, dict(architecture_events=self.events), enabled=True,
                                 admission=self.nxs["admission"], site=offset)
            answer = barrier.call(kind, pc, operand)
            self.barriers.append(dict(pc=pc, **barrier.state()))
            return answer
        if kind in (11, 14):
            return old.control(d, p, kind, pc, operand)
        assert kind in (12, 13)
        read = kind == 12
        assert d.main_decoded[pc][0] == ("mrs" if read else "msr")
        assert not read or operand == word
        ev = dict(kind=kind, pc=pc, word=word, operand=operand, known=False, value=0,
                  native_hardware_completion=False)
        if offset == 0x753A0:
            # The actual MIDR destination is XZR. Only retirement is observed.
            assert read and word == 0xD538001F
            cpu.emu_start(pc, 0, count=1)
            assert cpu.reg_read(stacks.A.UC_ARM64_REG_PC) == pc + 4
            ev.update(known=True, execution="retained CPU MRS XZR,MIDR_EL1", destination_discarded=True)
            return True, 0, ev
        physical, path = stacks.live.translate(d, pc)
        assert d.main_reader.read(physical, 4) == d.main_words[pc]
        ev.update(physical=physical, path=path, source_pin=p.protection["source_pin"])
        value = 0
        name = self.registers.protection_name(word)
        if offset == THREAD or offset in TP_READS or offset in GL_READS:
            assert read == (offset != THREAD)
            guarded = offset in GL_READS
            slot = "SCXTNUM_EL1" if guarded else "TPIDR_EL1"
            if not read:
                assert d.c["thread_pointer_domain"] == stacks.STORAGE and word == 0xD51CD040
                cpu.cpr_write(*stacks.TPIDR, operand)
                d.regs["tpidr_el2"] = cpu.cpr_read(*stacks.TPIDR)
                assert d.regs["tpidr_el2"] == operand
                p.host.writable.add(slot)
            result = p.host.event("mrs" if read else "msr", slot, 0 if read else operand)
            assert result is not None
            if read:
                value = result
            if not guarded:
                assert p.host.registers[slot] == cpu.cpr_read(*stacks.TPIDR)
            ev.update(source_register="TPIDR_GL2" if guarded else "TPIDR_EL2",
                      execution="pinned REMAP", host_remap=p.host.events[-1:])
        elif offset in SPECIAL:
            name = SPECIAL[offset]
            assert read == (name in ("GXF_STATUS_EL1", "CURRENTEL"))
            value = self.registers.access(name, cpu.reg_read(stacks.A.UC_ARM64_REG_PSTATE),
                                          write=None if read else operand)
            ev.update(source_register=name, execution="pinned guarded register handler")
        elif name in self.initial:
            ev.update(source_register=name, execution="pinned control shadow")
            if not self.allow_init:
                ev.update(reason="control read requires the software sprr_init_cpu initializers")
                return False, 0, ev
            answer = p.control.call(p.host, register=name, is_read=read, value=0 if read else operand)
            assert answer["completed"] and not answer["events"]
            value = answer["result"]
            if read:
                assert value == self.initial[name]
                ev["value_origin"] = "pinned sprr_init_cpu software control"
        elif name in p.protection["range_state"]["values"]:
            assert read
            answer = p.source.call("guest_masked", p.host, register=name, is_read=True)
            assert answer["completed"] and not answer["events"]
            value = answer["result"]
            assert value == p.protection["range_state"]["values"][name]
            ev.update(source_register=name, execution="pinned masked range read",
                      value_origin="same main 766C0..76718", range_access=answer["range_access"])
        elif offset in (0x6B8B8, 0x6B8DC, 0x75374):
            assert not read
            operation, name = {0x6B8B8: ("guest_gxf_stored", "GXF_ENTER_EL1"),
                               0x6B8DC: ("sysreg", "GXF_CONFIG_EL1"),
                               0x75374: ("guest_vbar", "VBAR_EL1")}[offset]
            answer = p.source.call(operation, p.host, register=name, value=operand,
                                   spsr=cpu.reg_read(stacks.A.UC_ARM64_REG_PSTATE))
            if not answer["completed"]:
                ev.update(reason=answer["pending"])
                return False, 0, ev
            value = answer["result"]
            ev.update(source_register=name, execution=operation, source_events=answer["events"])
        else:
            ev.update(reason="register outside bound source cases")
            return False, 0, ev
        if read and word & 31 != 31:
            cpu.reg_write(stacks.f.rid(word & 31), value)
        cpu.reg_write(stacks.A.UC_ARM64_REG_PC, pc + 4)
        d.pac_fetches.append(dict(pc=pc, physical=physical, word=d.main_words[pc].hex(), path=path))
        ev.update(known=True, value=value)
        return True, value, ev


def comparable_slots(snapshot):
    """Compare original alias offsets across independent host allocations."""
    for event in snapshot["architecture_events"]:
        if "range_access" not in event:
            continue
        slot = event["range_access"]
        slot["shadow_offset"] = slot.pop("shadow_address") - slot.pop("handle")
        assert Path(slot.pop("library")).name == "source_adapter.so"
    return snapshot


def run(parent, source, out, start):
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    if (co / "checks.json").exists():
        return load(co / "checks.json")
    case = load(source / "input.json.gz")
    case["post_guard_controls"] = dict(start=start, control_initializers=start in CONTROL,
        source_registers_shared=True, native_control_values_observed=False)
    if not (out / "input.json.gz").exists():
        compressed(out / "input.json.gz", case)
    assert case == load(out / "input.json.gz")
    for own, dest, filename in ((False, out, "target.json.gz"), (True, co, "C-v1/C.json.gz")):
        if not (out / filename).exists():
            saved = load(source / filename)
            result = nxs.actor(case, source, saved, dest, own, True, saved["nxs"]["admission"],
                               segment=Segment(parent, start))
            compressed(out / filename, result)
    target, own = load(out / "target.json.gz"), load(co / "C.json.gz")
    assert not own["errors"], own["errors"]
    result = stacks.init.cpu.compare_state(comparable_slots(target), comparable_slots(own))
    for key in ("guarded_slots", "control_slots", "initial_control_slots", "post_guard",
                "later_barriers", "nxs", "saved_slot_known_mask"):
        assert target[key] == own[key], key
    assert target["frame"]["q"] == load(source / "target.json.gz")["frame"]["q"]
    base = stacks.f.base(case)
    offset = target["stop"] - base
    actions = target["architecture_events"]
    result.update(start=hex(start), stop_offset=hex(offset), status="PASS", actual_main=True,
        original_prefix_words_reexecuted=0, full_PSTATE=hex(target["architecture"]["PSTATE"]),
        shared_register_model=True, control_initializers_admitted=start in CONTROL,
        completed_nxs=len(target["later_barriers"]), continuation_complete=not target["strict"])
    if start == THREAD:
        assert target["architecture"]["registers"]["tpidr_el2"] == base + 0x9C030
        if offset in CONTROL:
            assert not actions[-1]["known"] and actions[-1]["kind"] == 12
            result["pending_control"] = actions[-1]["source_register"]
    if offset == old.END:
        actor = target["post_guard"]["backend"]
        assert actor["gxf_stored"]["GXF_ENTER_EL1"] == base + 0x603F8
        assert actor["mmu_el20"]["gxf_config"] == 0x2D
        assert target["guarded_slots"]["VBAR_GL1"] == base + 0x64000
        assert target["accesses"][-1][1:] == [base + 0x74FB4, base + 0x9C031, 1, "01"]
        result.update(started=1, finalizer_reached=True,
            range_reads=sum("range_access" in e for e in actions),
            control_reads=sum("value_origin" in e and "range_access" not in e for e in actions),
            control_writes=sum(e.get("execution") == "pinned control shadow" and e["kind"] == 13
                               for e in actions))
    save(co / "checks.json", result)
    print("post-guard", hex(start), "->", hex(offset), result["instructions"],
          result["accesses"], result["architecture_events"], result["mutable_bytes"], flush=True)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=PARENT)
    parser.add_argument("--output", type=Path, default=OUT)
    parser.add_argument("--source-controls", action="store_true")
    args = parser.parse_args()
    strict = args.output / "before-controls"
    first = run(args.parent, args.parent, strict, THREAD)
    next_pc = int(first["stop_offset"], 16)
    if args.source_controls and next_pc in CONTROL:
        run(args.parent, strict, args.output / "source", next_pc)


if __name__ == "__main__":
    main()
