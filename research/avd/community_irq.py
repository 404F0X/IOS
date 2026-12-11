"""Resume saved target AVD WFI frames with an explicit offline IRQ input.

Only privileged Thread/MSP, no FP, no nested exception is supported. The missing
hardware bank is a named new ABI; no bank value is attributed to the device.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import struct

import unicorn
from unicorn import arm_const as ar
from community_emulator import (PIN, RAM_BASE, adapter_class, load_community,
                                sha, target_blob, vector_entry)

EXC_RETURN = 0xFFFFFFF9
FRAME_REGS = ("r0", "r1", "r2", "r3", "r12", "lr", "pc", "xpsr")
BANK_ABI = dict(provenance="NEW_OFFLINE_PRIVILEGED_THREAD_MSP_ABI",
    control=0, primask=0, basepri=0, faultmask=0, ccr_stkalign=1,
    fp_context=False, other_pending_exceptions=False, irq_is_deliverable=True,
    external_event_origin="explicit offline IRQ number; AP trigger not asserted",
    unused_psp="unknown, not consumed")


def reg(machine, name, value=None):
    n = getattr(ar, "UC_ARM_REG_" + name.upper())
    if value is None:
        return machine.emu.reg_read(n)
    machine.emu.reg_write(n, value)


def frame_words(registers, stkalign):
    if registers["sp"] & 3 or registers["xpsr"] & 0x1FF:
        raise ValueError("requires aligned Thread state")
    if not registers["xpsr"] & (1 << 24):
        raise ValueError("requires Thumb state")
    padding = bool(stkalign and registers["sp"] & 4)
    sp = registers["sp"] - 32 - (4 if padding else 0)
    words = [registers[n] for n in FRAME_REGS]
    # Input event is accepted after WFI completes. Return to the next instruction.
    words[6] += 2
    words[7] = (words[7] & ~(1 << 9)) | (int(padding) << 9)
    return sp, words


def restore_saved(source, saved, revision, budget=1000):
    saved = Path(saved)
    result = json.loads((saved / "result.json").read_text())
    blob = (saved / "firmware.bin").read_bytes()
    layout = target_blob(blob, revision)
    upstream, _ = load_community(source)
    machine = adapter_class(upstream)(saved / "firmware.bin", layout, budget)
    machine.map_mmio()
    machine.set_mmio_map()
    ram = (saved / "ram.bin").read_bytes()
    machine.emu.mem_write(RAM_BASE, ram)
    machine.initialized.update(json.loads((saved / "initialized.json").read_text()))
    for name, value in result["registers"].items():
        reg(machine, name, value)
    return machine, result, blob


def enter_irq(machine, saved_result, blob, irq, bank):
    if bank != BANK_ABI:
        raise ValueError("explicit supported offline bank ABI required")
    regs = saved_result["registers"]
    if saved_result["stop"]["kind"] != "wfi" or blob[regs["pc"]:regs["pc"] + 2] != b"\x30\xbf":
        raise ValueError("source must be the saved pre-WFI frame")
    # VTOR and NVIC ISER state derive from actual writes in the saved run.
    vtor_writes = [e for e in saved_result["accesses"]
                   if e["op"] == "write" and e["address"] == 0xE000ED08]
    if not vtor_writes:
        raise ValueError("missing target VTOR writer")
    vtor = vtor_writes[-1]["value"]
    enabled = 0
    for event in saved_result["accesses"]:
        if event["op"] == "write" and event["address"] == 0xE000E100 + (irq // 32) * 4:
            enabled |= event["value"]
    if not enabled & (1 << (irq % 32)):
        raise ValueError("IRQ not enabled by saved target writes")
    vector = vector_entry(blob, irq, vtor)
    sp, words = frame_words(regs, bank["ccr_stkalign"])
    machine.emu.mem_write(sp, struct.pack("<8I", *words))
    machine.initialized.update(range(sp, sp + 32))
    for name in ("control", "primask", "basepri", "faultmask"):
        reg(machine, name, bank[name])
    reg(machine, "msp", sp)
    reg(machine, "sp", sp)
    reg(machine, "lr", EXC_RETURN)
    reg(machine, "xpsr", (regs["xpsr"] & ~0x1FF) | (irq + 16))
    reg(machine, "pc", vector["handler"])
    return dict(kind="architectural_basic_exception_entry", vector=vector,
        offline_bank_abi=bank, old_sp=regs["sp"], frame_sp=sp, words=words,
        padding_bytes=regs["sp"] - sp - 32, exc_return=EXC_RETURN,
        nvic_enabled_by_target=True, nvic_pending=False, nvic_active=True,
        exception_number=irq + 16, return_pc=words[6])


def exception_return(machine, entry):
    # Unicorn 2.1.4 executes target BX LR then reports its M-profile EXC_RETURN
    # transition as UC_ERR_EXCEPTION. Complete that architecture boundary here.
    if not (machine.trace[-1]["bytes"] == "7047" and
            reg(machine, "pc") == EXC_RETURN & ~1 and
            reg(machine, "lr") == EXC_RETURN and
            reg(machine, "ipsr") == entry["exception_number"]):
        raise ValueError("not the supported target BX LR exception return")
    sp = reg(machine, "msp")
    if sp != entry["frame_sp"]:
        raise ValueError("handler MSP does not point to exception frame")
    if any(a not in machine.initialized for a in range(sp, sp + 32)):
        raise ValueError("uninitialized exception frame")
    words = list(struct.unpack("<8I", machine.emu.mem_read(sp, 32)))
    if words[7] & 0x1FF or not words[7] & (1 << 24) or words[6] & 1:
        raise ValueError("invalid Thread/Thumb stacked return state")
    for name, value in zip(FRAME_REGS, words):
        if name not in ("pc", "xpsr"):
            reg(machine, name, value)
    # stacked bit9 describes stack padding, not a live Thread xPSR bit.
    reg(machine, "xpsr", words[7] & ~(1 << 9))
    final_sp = sp + 32 + (4 if words[7] & (1 << 9) else 0)
    reg(machine, "msp", final_sp)
    reg(machine, "sp", final_sp)
    reg(machine, "pc", words[6] | 1)
    return dict(kind="architectural_exception_return", implementation="explicit basic-frame unstack",
                unicorn_boundary="UC_ERR_EXCEPTION after actual target BX LR",
                words=words, sp=final_sp, pc=words[6], nvic_active=False,
                exception_number=0)


def save_machine(machine, directory, result):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    registers = {n: reg(machine, n) for n in [*(f"r{i}" for i in range(13)),
        "sp", "lr", "pc", "xpsr", "msp", "psp", "control", "primask",
        "basepri", "faultmask", "ipsr"]}
    # PSP's saved engine value is explicitly outside the consumed ABI.
    result["registers"] = registers
    result["unused_psp_status"] = "engine value only; not a device bank observation"
    ram_end = (machine.layout["initial_sp"] + 4095) & ~4095
    ram = bytes(machine.emu.mem_read(RAM_BASE, ram_end - RAM_BASE))
    (directory / "ram.bin").write_bytes(ram)
    (directory / "initialized.json").write_text(json.dumps(sorted(
        a for a in machine.initialized if RAM_BASE <= a < ram_end)))
    (directory / "trace.jsonl").write_text("".join(json.dumps(x) + "\n" for x in machine.trace))
    result.update(stop=machine.stop, mmio_accesses=machine.accesses,
                  ram_sha256=sha(ram), ram_base=RAM_BASE)
    (directory / "result.json").write_text(json.dumps(result, indent=2) + "\n")


def restore_checkpoint(source, checkpoint):
    """Restore the active IRQ Frame/RAM without entry stacking or reset replay."""
    checkpoint = Path(checkpoint)
    result = json.loads((checkpoint / "result.json").read_text())
    machine, _, blob = restore_saved(source, result["source_saved_frame"], result["revision"])
    machine.emu.mem_write(RAM_BASE, (checkpoint / "ram.bin").read_bytes())
    machine.initialized = set(range(len(blob))) | set(json.loads(
        (checkpoint / "initialized.json").read_text()))
    for name, value in result["registers"].items():
        if name not in ("psp", "ipsr"):
            reg(machine, name, value)
    return machine, result, blob


def run(source, saved_root, output, bank):
    if bank != BANK_ABI:
        raise ValueError("explicit offline bank required")
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    all_results = []
    for revision in (0x198, 0x1A0):
        saved = Path(saved_root) / f"revision-{revision:x}"
        for irq in (1, 2, 5):
            machine, previous, blob = restore_saved(source, saved, revision)
            entry = enter_irq(machine, previous, blob, irq, bank)
            events = [entry]
            try:
                machine.emu.emu_start(entry["vector"]["handler"], 0)
            except unicorn.UcError as exc:
                if (exc.errno == unicorn.UC_ERR_EXCEPTION and irq == 5 and machine.stop is None):
                    events.append(exception_return(machine, entry))
                    machine.emu.emu_start(reg(machine, "pc") | 1, 0)
                elif machine.stop is None:
                    machine.stop = dict(kind="unicorn_error", error=str(exc), pc=reg(machine, "pc"))
            blocked = machine.stop["kind"] in ("uninitialized_ram", "needs_mmio_read", "unmapped_memory")
            result = dict(revision=revision, irq=irq, source_saved_frame=str(saved),
                source_ram_sha256=previous["ram_sha256"], source_pin=PIN,
                firmware_sha256=sha(blob), events=events,
                new_instruction_hook_visits=len(machine.trace),
                new_retired_instructions=len(machine.trace) - int(blocked),
                active_irq=irq if len(events) == 1 else None,
                reset_instructions_reexecuted=0, selection_status="conditional_candidate")
            directory = output / f"revision-{revision:x}-irq-{irq}"
            save_machine(machine, directory, result)
            all_results.append(result)
    summary = dict(results=all_results, bank_abi=bank,
                   reset_instructions_reexecuted=0, source_pin=PIN)
    (output / "results.json").write_text(json.dumps(summary, indent=2) + "\n")
    for r in all_results:
        print(json.dumps({k:r[k] for k in ("revision", "irq", "new_retired_instructions", "stop")}))
    return summary


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for n in ("source", "saved-root", "output", "bank-abi"):
        p.add_argument("--" + n, type=Path, required=True)
    a = p.parse_args()
    run(a.source, a.saved_root, a.output, json.loads(a.bank_abi.read_text()))
