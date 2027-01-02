"""Bounded, strict target reset adapter around eiln/avd's original emulator.

Run in the existing WSL Unicorn environment. No device access. J293 hardware
defaults, fixed IRQ entry and synthetic WFI return are deliberately excluded.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct

import capstone
import unicorn
from unicorn import arm_const as ar

from selector import select_revision

PIN = "e8dfcb70dcef9fbf6cc4f11443647d9d49c3d270"
EMULATOR_SHA256 = "2f4291fc695feadfd2fe4d59a8c890b4368c3573804b8ced30bd4234e5f0d397"
# Known target factory routes; these are candidates until the actual accessor
# and revision MMIO inputs have been produced by their own lifecycle.
TARGETS = {0x198: (0x1BB2A0, 0xD770), 0x1A0: (0x1A3A40, 0xE9E8),
           0x1A1: (0x1A3A40, 0xE9E8)}
RAM_BASE = 0x10000000
TARGET_HASHES = {
    0x198: "10aed8f31ae5d2778322e5a337d87fbfba914ca970372093229f9d7c1cb1fd7b",
    0x1A0: "d389beffd4ef2a71f37d593d0c78ddd2cbaeb28f5c5d559f3a4a703a7a2ad76f",
    0x1A1: "d389beffd4ef2a71f37d593d0c78ddd2cbaeb28f5c5d559f3a4a703a7a2ad76f",
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def load_community(root):
    root = Path(root)
    receipt = json.loads((root / "source.json").read_text())
    if receipt["commit"] != PIN:
        raise ValueError("community pin mismatch")
    if sha((root / "avd_emu.py").read_bytes()) != EMULATOR_SHA256:
        raise ValueError("pinned emulator bytes mismatch")
    for name, digest in receipt["sha256"].items():
        if sha((root / name).read_bytes()) != digest:
            raise ValueError(f"community source mismatch: {name}")
    spec = importlib.util.spec_from_file_location("eiln_avd_pinned", root / "avd_emu.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module, receipt


def target_blob(blob, revision):
    if revision not in TARGETS or sha(blob) != TARGET_HASHES[revision]:
        raise ValueError("not the recovered target firmware for this revision")
    return reset_layout(blob)


def vector_entry(blob, irq, vtor=0):
    """Architectural external IRQ index, relative to target VTOR, no injection."""
    if not isinstance(irq, int) or irq < 0 or vtor < 0 or vtor % 128:
        raise ValueError("invalid Cortex-M vector index/base")
    offset = vtor + (16 + irq) * 4
    if offset + 4 > len(blob):
        raise ValueError("vector outside firmware")
    handler = struct.unpack_from("<I", blob, offset)[0]
    if not handler & 1 or handler >= len(blob):
        raise ValueError("invalid Thumb handler")
    return dict(irq=irq, vtor=vtor, vector_offset=offset, handler=handler)


def reset_layout(blob):
    """Decode this target's startup operands, never a J293 fixed address."""
    sp, reset = struct.unpack_from("<II", blob)
    if not (reset & 1 and 0x40 <= reset < len(blob) and
            RAM_BASE < sp <= RAM_BASE + 0x20000 and sp % 8 == 0):
        raise ValueError("unsupported target vectors")
    md = capstone.Cs(capstone.CS_ARCH_ARM,
                     capstone.CS_MODE_THUMB | capstone.CS_MODE_MCLASS)
    code = list(md.disasm(blob[reset & ~1:(reset & ~1) + 0x54], reset & ~1))
    # The exact decoded shape establishes the meanings of the immediate pairs.
    expected = ["push", "add", "movw", "movw", "movt", "movt", "subs",
                "movw", "movt", "adds", "bic", "bl", "movw", "movw",
                "movt", "movt", "subs", "movs", "movs", "bl", "movw",
                "movt", "str", "bl", "wfi", "b"]
    if [i.mnemonic for i in code[:26]] != expected:
        raise ValueError("unsupported reset instruction shape")
    def pair(low, high, register):
        a, b = code[low].op_str.split(", "), code[high].op_str.split(", ")
        if a[0] != register or b[0] != register:
            raise ValueError("reset register mismatch")
        return int(a[1][1:], 0) | int(b[1][1:], 0) << 16
    data_start, data_end = pair(2, 4, "r0"), pair(3, 5, "r1")
    length = pair(7, 8, "r1")
    bss_start, bss_end = pair(12, 14, "r0"), pair(13, 15, "r1")
    if not (length == len(blob) and data_start == data_end == bss_start and
            RAM_BASE <= bss_start <= bss_end < sp):
        raise ValueError("reset data/BSS bounds mismatch")
    return dict(initial_sp=sp, reset=reset, data_start=data_start,
                data_end=data_end, bss_start=bss_start, bss_end=bss_end,
                firmware_size=length, wfi=code[24].address,
                main_entry=int(code[23].op_str[1:], 0),
                instructions=[dict(pc=i.address, bytes=i.bytes.hex(),
                                   mnemonic=i.mnemonic, operands=i.op_str)
                              for i in code[:26]])


def adapter_class(upstream):
    class StrictTarget(upstream.AVDEmulator):
        def __init__(self, firmware, layout, budget):
            self.layout, self.budget = layout, budget
            self.trace, self.accesses = [], []
            self.stop = None
            self.initialized = set(range(layout["firmware_size"]))
            self.bss_initialized = False
            self.register_frame = None
            super().__init__(str(firmware), stfu=True)

        def halt(self, kind, **fields):
            if self.stop is None:
                self.stop = dict(kind=kind, pc=self.emu.reg_read(ar.UC_ARM_REG_PC),
                                 **fields)
            self.emu.emu_stop()

        def set_mmio_defaults(self):
            # Original start() invokes this hook. Its J293 FIFO config, counters
            # and completion bits have no target provenance and are not seeded.
            pass

        def map_mmio(self):
            super().map_mmio()
            # Original maps 64KiB; target 1a0/1a1 vector SP is 0x10012000.
            # Extend only that vector-bounded local RAM interval.
            end = upstream.round_up(self.layout["initial_sp"], 0x1000)
            if end > RAM_BASE + upstream.AVD_CM3_SRAM_SIZE:
                self.emu.mem_map(RAM_BASE + upstream.AVD_CM3_SRAM_SIZE,
                                 end - RAM_BASE - upstream.AVD_CM3_SRAM_SIZE)
            self.emu.hook_add(unicorn.UC_HOOK_MEM_READ | unicorn.UC_HOOK_MEM_WRITE,
                              self.ram_access, begin=RAM_BASE, end=end - 1)
            self.emu.hook_add(unicorn.UC_HOOK_MEM_READ | unicorn.UC_HOOK_MEM_WRITE,
                              self.ram_access, begin=0, end=0xFFFF)
            self.emu.hook_add(unicorn.UC_HOOK_MEM_INVALID, self.invalid_access)

        def invalid_access(self, emu, access, address, size, value, user):
            self.halt("unmapped_memory", access=access, address=address, width=size,
                      value=value)
            return False

        def ram_access(self, emu, access, address, size, value, user):
            if access == unicorn.UC_MEM_WRITE:
                self.initialized.update(range(address, address + size))
            else:
                missing = next((a for a in range(address, address + size)
                                if a not in self.initialized), None)
                if missing is not None:
                    self.halt("uninitialized_ram", address=address, width=size,
                              first_missing=missing)

        def hook_mmio(self, emu, access, address, size, value, user):
            event = dict(pc=emu.reg_read(ar.UC_ARM_REG_PC), address=address,
                         width=size, op="read" if access == unicorn.UC_MEM_READ else "write")
            if access == unicorn.UC_MEM_READ:
                self.accesses.append(event)
                self.halt("needs_mmio_read", address=address, width=size)
            else:
                event["value"] = value
                self.accesses.append(event)
                # Recording a write doesn't synthesize device state or IRQs.
                if address == 0xE000ED08:
                    super().hook_mmio(emu, access, address, size, value, user)

        def hook_code(self, emu, address, size, user):
            if self.stop is not None:
                emu.emu_stop()
                return
            if not 0 <= address < address + size <= len(self.firmware):
                self.halt("non_firmware_execution", address=address, width=size)
                return
            if len(self.trace) >= self.budget:
                self.halt("instruction_budget", budget=self.budget)
                return
            raw = bytes(emu.mem_read(address, size))
            if raw != self.firmware[address:address + size]:
                self.halt("modified_code", address=address)
                return
            if address == self.layout["main_entry"]:
                start, end = self.layout["bss_start"], self.layout["bss_end"]
                self.bss_initialized = (all(a in self.initialized for a in range(start, end))
                                        and bytes(emu.mem_read(start, end - start)) ==
                                        bytes(end - start))
            if raw == b"\x30\xbf":
                self.halt("wfi", address=address)
                return
            self.trace.append(dict(pc=address, bytes=raw.hex()))
            super().hook_code(emu, address, size, user)

    return StrictTarget


def run(kernel, source, output, revisions=(0x198, 0x1A0), budget=100000):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    upstream, receipt = load_community(source)
    adapter = adapter_class(upstream)
    results = []
    # Read only the two previously established byte ranges; no vector scan.
    with Path(kernel).open("rb") as stream:
        for revision in revisions:
            if revision not in TARGETS:
                raise ValueError("revision outside T8132 H16 candidate routes")
            offset, size = TARGETS[revision]
            route = select_revision(revision)
            if route["firmware_file_offset"] != offset:
                raise ValueError("selector route mismatch")
            stream.seek(offset)
            blob = stream.read(size)
            layout = target_blob(blob, revision)
            directory = output / f"revision-{revision:x}"
            directory.mkdir(exist_ok=True)
            firmware = directory / "firmware.bin"
            firmware.write_bytes(blob)
            machine = adapter(firmware, layout, budget)
            error = None
            try:
                machine.start()  # Actual pinned community start / map / Uc setup.
            except unicorn.UcError as exc:
                error = str(exc)
                if machine.stop is None:
                    machine.stop = dict(kind="unicorn_error", error=error,
                                        pc=machine.emu.reg_read(ar.UC_ARM_REG_PC))
            registers = {name: machine.emu.reg_read(getattr(ar, "UC_ARM_REG_" + name.upper()))
                         for name in [*(f"r{i}" for i in range(13)), "sp", "lr", "pc", "xpsr",
                                      "msp", "psp", "control", "primask", "basepri", "faultmask"]}
            ram_end = upstream.round_up(layout["initial_sp"], 0x1000)
            ram = bytes(machine.emu.mem_read(RAM_BASE, ram_end - RAM_BASE))
            (directory / "ram.bin").write_bytes(ram)
            (directory / "initialized.json").write_text(json.dumps(sorted(
                a for a in machine.initialized if RAM_BASE <= a < ram_end)))
            (directory / "trace.jsonl").write_text("".join(json.dumps(t) + "\n" for t in machine.trace))
            result = dict(revision=revision, selection_status="conditional_candidate",
                route=route, firmware_file_offset=offset, firmware_sha256=sha(blob),
                firmware_size=size, layout=layout, instruction_hook_visits=len(machine.trace),
                irq_vector_entries=[vector_entry(blob, irq) for irq in (1, 2, 4, 5)],
                bss_initialized_before_main=machine.bss_initialized,
                stop=machine.stop, unicorn_error=error, registers=registers,
                accesses=machine.accesses, ram_base=RAM_BASE, ram_sha256=sha(ram),
                upstream_methods_executed=["AVDEmulator.__init__", "AVDEmulator.start",
                    "AVDEmulator.map_mmio", "AVDEmulator.set_mmio_map", "AVDEmulator.hook_code"],
                hardware_defaults_installed=False, synthetic_irq_delivered=False)
            (directory / "result.json").write_text(json.dumps(result, indent=2) + "\n")
            results.append(result)
    summary = dict(source_commit=PIN, source_receipt=receipt, kernel=str(kernel),
        unicorn_version=unicorn.__version__, capstone_version=capstone.__version__,
        scope="T8132 target firmware reset, finite vector-bounded local RAM; no device",
        runtime_selection="requires actual accessor/MMIO lifecycle; both candidates run separately",
        results=results)
    (output / "results.json").write_text(json.dumps(summary, indent=2) + "\n")
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--revision", type=lambda x: int(x, 0), action="append")
    parser.add_argument("--budget", type=int, default=100000)
    args = parser.parse_args()
    summary = run(args.kernel, args.source, args.output,
                  tuple(args.revision) if args.revision else (0x198, 0x1A0), args.budget)
    for result in summary["results"]:
        print(json.dumps({k: result[k] for k in ("revision", "instruction_hook_visits",
              "bss_initialized_before_main", "stop")}))
