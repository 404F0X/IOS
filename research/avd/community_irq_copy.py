"""Continue the retained AVD AP boundary into its real word-copy helper.

The preceding boundary saved known GPRs only. A new explicit local caller stack
and canaries fill the uncaptured caller context; no receiver/source/SRAM bytes
are initialized. A second stage runs the real receiver base constructor, with
an explicit provider-pointer argument, on this same sparse Bus.
"""
from __future__ import annotations
import argparse
import copy
import json
from pathlib import Path
import struct
import sys

import capstone
import unicorn
from unicorn import arm64_const as ar
from locate import macho, map_va

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sptm.owner_pac import qarma

B = 0xFFFFFE0000000000
HELPER, SOURCE_LOAD = B + 0x89602A8, B + 0x89602D8
CTOR, CTOR_END = B + 0x895E844, B + 0x895E8A8
STACK, STACK_END = 0x740000, 0x744000
CTOR_STACK, CTOR_STACK_END = 0x750000, 0x754000
CTOR_RETURN = 0x7FFF9000
IB = (0x51B3D7A92CE0468F, 0xA17C38E690D25B4F)
DA = (0x2DB571A9E30C684F, 0xF19C5720AB4E86D3)
KEY_PROFILE = dict(provenance="NEW_AVD_COPY_LOCAL_QARMA5_ABI; software keys only",
                   IB=list(IB), DA=list(DA), algorithm="qarma5", version="base")


def sign(pointer, modifier, key):
    return qarma.sign_canonical48(pointer, modifier, *key, algorithm="qarma5", version="base")


class Missing(Exception):
    def __init__(self, **detail):
        self.detail = detail


class Bus:
    def __init__(self):
        self.memory = {}
        self.accesses = []
        self.stop = None

    def read(self, pc, address, width):
        missing = next((address + j for j in range(width) if address + j not in self.memory), None)
        if missing is not None:
            raise Missing(kind="memory", pc=pc, address=address, width=width, first_missing=missing)
        value = int.from_bytes(bytes(self.memory[address + j] for j in range(width)), "little")
        self.accesses.append(dict(op="read", pc=pc, address=address, width=width, value=value))
        return value

    def write(self, pc, address, width, value):
        # Only the fresh local stacks and receiver object may gain backing.
        # The source packet, provider and shared SRAM have no implicit backing.
        if not any(a <= address and address + width <= z for a, z in
                   ((STACK, STACK_END), (CTOR_STACK, CTOR_STACK_END), (0x500000, 0x501000))):
            raise Missing(kind="write_backing", pc=pc, address=address, width=width)
        value &= (1 << (8 * width)) - 1
        for j, byte in enumerate(value.to_bytes(width, "little")):
            self.memory[address + j] = byte
        self.accesses.append(dict(op="write", pc=pc, address=address, width=width, value=value))


def frame(machine):
    return dict(x=[machine.reg_read(getattr(ar, f"UC_ARM64_REG_X{j}")) for j in range(31)],
                sp=machine.reg_read(ar.UC_ARM64_REG_SP), pc=machine.reg_read(ar.UC_ARM64_REG_PC),
                nzcv=machine.reg_read(ar.UC_ARM64_REG_NZCV))


def boundary_frame(saved):
    """Restore exactly the saved known subset; label the additional ABI."""
    x = [0xA0B00000 + j * 0x101 for j in range(31)]
    x[:4] = saved["stop"]["args"]
    x[8], x[9] = 0x60, 0x1092CF4
    x[19], x[20], x[21] = x[0], x[2], x[1]
    x[30] = B + 0x89DA310  # Real BL return from the saved nine-instruction block.
    return dict(x=x, sp=STACK_END - 0x100, pc=saved["stop"]["pc"], nzcv=0xA0000000), dict(
        provenance="NEW_UNCAPTURED_CALLER_CONTEXT_ABI; known saved args/GPRs retained",
        stack_base=STACK, stack_end=STACK_END, sp=STACK_END - 0x100,
        uncaptured_gpr_canaries={f"x{j}":x[j] for j in range(31) if j not in (0,1,2,3,8,9,19,20,21,30)},
        nzcv=0xA0000000, architecture=KEY_PROFILE,
        source_packet="absent", provider_object="absent", shared_sram="absent")


def load_words(kernel):
    raw = Path(kernel).read_bytes()
    outer = macho(raw)
    avd = next(e for e in outer["entries"] if e["id"] == "com.apple.driver.AppleAVD")
    image = macho(raw, avd["file_offset"])
    cs = capstone.Cs(capstone.CS_ARCH_ARM64, 0)
    code, decoded = {}, []
    for a, z in ((HELPER, B + 0x8960358), (CTOR, CTOR_END)):
        off = map_va(image, a, z-a)
        for i in cs.disasm(raw[off:off+z-a], a):
            code[i.address] = bytes(i.bytes)
            decoded.append(dict(pc=i.address, bytes=i.bytes.hex(), mnemonic=i.mnemonic, operands=i.op_str))
    return code, decoded


def execute(code, incoming, bus, *, return_address=None):
    machine = unicorn.Uc(unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM)
    machine.ctl_set_cpu_model(ar.UC_CPU_ARM64_MAX)
    pages = set()
    def admit(address):
        page = address & ~4095
        if page not in pages:
            machine.mem_map(page, 4096)
            pages.add(page)
    for pc, data in code.items():
        admit(pc)
        machine.mem_write(pc, data)
    for address in (0x500000, 0x510000, 0x600000, STACK_END-0x1000, CTOR_STACK_END-0x1000):
        admit(address)
    if return_address is not None:
        admit(return_address)
    for address, value in bus.memory.items():
        admit(address)
        machine.mem_write(address, bytes([value]))
    for j, value in enumerate(incoming["x"]):
        machine.reg_write(getattr(ar, f"UC_ARM64_REG_X{j}"), value)
    machine.reg_write(ar.UC_ARM64_REG_SP, incoming["sp"])
    machine.reg_write(ar.UC_ARM64_REG_NZCV, incoming["nzcv"])
    trace, arch = [], []
    decoder = capstone.Cs(capstone.CS_ARCH_ARM64, 0)
    decoder.detail = True
    bus.stop = None
    def halt(detail):
        if bus.stop is None:
            bus.stop = detail
        machine.emu_stop()
    def instruction(uc, pc, size, user):
        if pc == return_address:
            halt(dict(kind="returned", pc=pc))
            return
        if pc not in code:
            halt(dict(kind="unbound_code", pc=pc))
            return
        if len(trace) >= 1000:
            halt(dict(kind="instruction_budget", pc=pc))
            return
        word = int.from_bytes(code[pc], "little")
        trace.append(dict(pc=pc, bytes=code[pc].hex()))
        decoded = next(decoder.disasm(code[pc], pc))
        if decoded.mnemonic.startswith(("ldr", "ldp")):
            memory = next(o.mem for o in decoded.operands
                          if o.type == capstone.arm64.ARM64_OP_MEM)
            if memory.index:
                halt(dict(kind="unsupported_load_address", pc=pc))
                return
            base = decoded.reg_name(memory.base)
            base = {"fp":"x29", "lr":"x30"}.get(base, base)
            register = ar.UC_ARM64_REG_SP if base == "sp" else getattr(ar, "UC_ARM64_REG_"+base.upper())
            address = uc.reg_read(register) + memory.disp
            first = decoded.reg_name(decoded.operands[0].reg)
            width = {"x":8,"w":4,"q":16,"d":8,"s":4,"h":2,"b":1}[first[0]]
            if decoded.mnemonic.startswith("ldp"):width *= 2
            missing = next((address+j for j in range(width) if address+j not in bus.memory), None)
            if missing is not None:
                # A64 Unicorn may commit an LDR's zero result after a memory
                # hook calls emu_stop. Stop before issue instead, preserving
                # destination and post-index registers on missing input.
                halt(dict(kind="memory",pc=pc,address=address,width=width,first_missing=missing))
                return
        if word == 0xD503237F:  # PACIBSP, explicit software QARMA5 ABI.
            pointer, modifier = uc.reg_read(ar.UC_ARM64_REG_X30), uc.reg_read(ar.UC_ARM64_REG_SP)
            value = sign(pointer, modifier, IB)
            uc.reg_write(ar.UC_ARM64_REG_X30, value)
            uc.reg_write(ar.UC_ARM64_REG_PC, pc+4)
            arch.append(dict(pc=pc, op="pacibsp", pointer=pointer, modifier=modifier, value=value))
        elif word == 0xDAC10A30:  # PACDA x16,x17 in the target base ctor.
            pointer, modifier = uc.reg_read(ar.UC_ARM64_REG_X16), uc.reg_read(ar.UC_ARM64_REG_X17)
            value = sign(pointer, modifier, DA)
            uc.reg_write(ar.UC_ARM64_REG_X16, value)
            uc.reg_write(ar.UC_ARM64_REG_PC, pc+4)
            arch.append(dict(pc=pc, op="pacda", pointer=pointer, modifier=modifier, value=value))
    def read(uc, access, address, size, value, user):
        pc = uc.reg_read(ar.UC_ARM64_REG_PC)
        try:
            value = bus.read(pc, address, size)
        except Missing as exc:
            halt(exc.detail)
            return
        uc.mem_write(address, value.to_bytes(size, "little"))
    def write(uc, access, address, size, value, user):
        try:
            bus.write(uc.reg_read(ar.UC_ARM64_REG_PC), address, size, value)
        except Missing as exc:
            halt(exc.detail)
    machine.hook_add(unicorn.UC_HOOK_CODE, instruction)
    machine.hook_add(unicorn.UC_HOOK_MEM_READ, read)
    machine.hook_add(unicorn.UC_HOOK_MEM_WRITE, write)
    try:
        machine.emu_start(incoming["pc"], 0)
    except unicorn.UcError as exc:
        if bus.stop is None:
            bus.stop = dict(kind="unicorn_error", error=str(exc), pc=machine.reg_read(ar.UC_ARM64_REG_PC))
    blocked = bus.stop["kind"] in ("memory", "write_backing")
    return dict(frame=frame(machine), stop=bus.stop, trace=trace,
                retired_instructions=len(trace)-int(blocked), architecture_events=arch)


def save(path, state, incoming, result, **metadata):
    path = Path(path)
    path.mkdir(parents=True, exist_ok=True)
    result = dict(result, incoming_frame=incoming, memory=[dict(address=a, value=v)
        for a,v in sorted(state.memory.items())], accesses=state.accesses, **metadata)
    (path / "checkpoint.json").write_text(json.dumps(result, indent=2)+"\n")
    return result


def run(kernel, boundary, output):
    code, decoded = load_words(kernel)
    boundary = json.loads(Path(boundary).read_text())
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    (output / "target-code.json").write_text(json.dumps(decoded, indent=2)+"\n")
    saved = []
    for previous in boundary["executions"]:
        slot = previous["slot"]
        initial, abi = boundary_frame(previous)
        bus = Bus()
        result = execute(code, initial, bus)
        assert result["stop"] == dict(kind="memory", pc=B+0x89602C0,
            address=initial["x"][0]+0x5A8, width=8, first_missing=initial["x"][0]+0x5A8)
        saved.append(save(output / f"slot-{slot}-helper", bus, initial, result,
                          source_boundary=previous, extension_abi=abi, shared_bytes_produced=0))
        if slot != 0:
            continue
        # Same sparse Bus, separate local ctor stack. Run the actual writer for
        # receiver+5a8, without placing provider/SRAM bytes in memory.
        ctor = copy.deepcopy(initial)
        ctor["pc"], ctor["sp"] = CTOR, CTOR_STACK_END-0x100
        ctor["x"][0], ctor["x"][1], ctor["x"][2] = initial["x"][0], 0x520000, 0x510000
        ctor["x"][30] = CTOR_RETURN
        bus.accesses = []
        produced = execute(code, ctor, bus, return_address=CTOR_RETURN)
        assert produced["stop"]["kind"] == "returned"
        save(output / "slot-0-base-constructor", bus, ctor, produced,
             constructor_abi=dict(provenance="NEW_POST_ALLOCATION_BASE_CTOR_COMPONENT_ABI",
                                  receiver=ctor["x"][0], owner=ctor["x"][1], provider=ctor["x"][2]),
             original_helper_frame_preserved=result["frame"], shared_bytes_produced=0)
        pending = copy.deepcopy(result["frame"])
        bus.accesses = []
        continuation = execute(code, pending, bus)
        assert continuation["stop"] == dict(kind="memory", pc=SOURCE_LOAD,
                                            address=initial["x"][2], width=4, first_missing=initial["x"][2])
        saved.append(save(output / "slot-0-source", bus, pending, continuation,
            original_helper_frame=result["frame"], provider_field_produced_by= B+0x895E874,
            copy_word_count=continuation["frame"]["x"][19],
            destination_avd_offset=continuation["frame"]["x"][21],
            shared_bytes_produced=0))
    summary = dict(status="NEW_STRICT_STOPS_RECORDED", helper=HELPER, revision=boundary["revision"],
        target_kernel=str(kernel), constructor_retired_instructions=produced["retired_instructions"],
        old_reset_or_irq_reexecuted=0, architecture_profile=KEY_PROFILE,
        helper_retired_instructions=sum(r["retired_instructions"] for r in saved),
        shared_bytes_produced=0,
        next_dependency="source packet backing at 0x600000, then provider object/vptr at 0x510000",
        results=[{k:r[k] for k in ("retired_instructions","stop","shared_bytes_produced")} for r in saved])
    (output / "results.json").write_text(json.dumps(summary, indent=2)+"\n")
    print(json.dumps(summary))


if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("kernel", "boundary", "output"):p.add_argument("--"+n, type=Path, required=True)
    a=p.parse_args();run(a.kernel,a.boundary,a.output)
