"""Join each actor's PE publication, ordinary clock call and name queries.

Saved ADT bytes and a private length-marker projection remain separate inputs.
Only compact numeric/configuration summaries are written to disk.
"""
from contextlib import closing
import copy
import ctypes as C
from importlib import metadata
import json
from pathlib import Path
import struct
import subprocess
import tempfile

import monitor_platform_model_check as model
import pmap_bootstrap_pe_clock_check as clock
from zone_submap_producer_check import blocks

ap, join, pe, dt = model.ap, model.join, model.pe, model.dt
OUT = model.handoff.LIVE / "monitor-platform-clock"


class Result(C.Structure):
    _fields_ = [("clock", clock.Result)] + [(name, C.c_uint64) for name in
        ("stop", "missing", "width")] + [(name, C.c_uint) for name in
        ("status", "returned", "required_property")]


def code(kernel):
    words, decoded = model.code(kernel)
    more, ops, _ = ap.vr.source(kernel, [ap.B + offset for offset in (
        0x87021CC, 0x87025B0, 0x8700834, 0x8125FCC,
        0x87010C0, 0x870136C, 0x87017B0, 0x8701858, 0x8701AA8,
        0x7FC6950, 0x7FC68C0,
    )])
    words.update(more)
    decoded.update(ops)
    raw = kernel.word(clock.ENTRY)[0]
    instruction = next(model.Cs(model.CS_ARCH_ARM64, model.CS_MODE_ARM).disasm(raw, clock.ENTRY))
    words[clock.ENTRY] = raw
    decoded[clock.ENTRY] = instruction.mnemonic, instruction.op_str
    assert instruction.mnemonic == "bl"
    return words, decoded


def build(temporary):
    library = Path(temporary) / "clock.so"
    result = subprocess.run([
        "gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
        str(join.HERE / "monitor_platform_clock.c"), "-o", str(library),
    ], capture_output=True, text=True)
    assert result.returncode == 0, "monitor_platform_clock.c compilation failed"
    lib = C.CDLL(str(library))
    lib.vm_monitor_platform_clock.argtypes = [C.c_void_p, C.c_size_t, C.c_uint64, C.c_uint,
        C.c_uint64, C.c_void_p, C.c_void_p, C.POINTER(ap.Bus), C.POINTER(Result)]
    return lib


def declare(kernel, original):
    c = copy.deepcopy(original)
    # Keep the cursor already reserved by publication(). The remaining SoC
    # globals and the clock table have their original KC cold declarations.
    declarations = []
    for address, size in (
        (clock.SOC + 8, 0x38), (clock.CLOCK, 0xC8),
        (ap.B + 0x70AF9B1, 0x550), (ap.B + 0x700FE70, 32),
        (ap.B + 0x7FC6940, 16),
    ):
        data, source = model.section(kernel, address, size)
        pe._admit(c, address, data)
        declarations.append(dict(address=hex(address), bytes=size, zero_fill=bool(source["zero_fill"])))
    c.update(entry=clock.ENTRY, return_sentinel=clock.STOP)
    return c, declarations


def semantic(lib, c, tree):
    cells = ap.memory(c["blocks"])
    view = lambda address, size: bytes(cells[address + i] for i in range(size))
    base, capacity, end, active = struct.unpack("<QQQI", view(dt.ROOT, 28))
    assert base + capacity == end
    soc = C.create_string_buffer(view(clock.SOC, 0x40), 0x40)
    frequencies = C.create_string_buffer(view(clock.CLOCK, 0xC8), 0xC8)
    result = Result()
    strict = []

    @ap.Read
    def read(_, pc, address, size, out):
        if any(address + i not in cells for i in range(size)):
            strict.append([1, pc, address, size])
            return 0
        out[0] = int.from_bytes(view(address, size), "little")
        return 1

    @ap.Write
    def write(*_):
        return 0

    @ap.Action
    def action(*_):
        return 0

    bus = ap.Bus(None, read, read, write, action)
    # The C parser receives the actual byte extent, independently of the
    # larger capacity published in PE. No capacity-sized zero buffer exists.
    status = lib.vm_monitor_platform_clock(tree, len(tree), base, active, clock.SOC,
        soc, frequencies, C.byref(bus), C.byref(result))
    if status >= 0:
        assert status == result.status
    cells.update(enumerate(bytes(soc), clock.SOC))
    cells.update(enumerate(bytes(frequencies), clock.CLOCK))
    return dict(status=status, blocks=blocks(cells), strict=strict, stop=result.stop,
                required_property={0: None, 1: "device_type", 2: "ranges"}[result.required_property],
                result={name: getattr(result.clock, name) for name, _ in clock.Result._fields_})


def run(c, actor, ram, tree, instructions, lib, platform_lib):
    c = copy.deepcopy(c)
    pe._admit(c, ram.tree, tree)
    assert len(tree) <= ram.length
    if actor == "target":
        got = dt.original(c, *instructions)
        cells = ap.memory(got["blocks"])
        strict = got["strict"]
        status = got["status"]
        public = {address: value for address, value in cells.items() if join.public(address)}
        touched = [(address - ram.tree, size) for mode, _, address, size, _ in got["accesses"]
                   if mode == "r" and ram.tree <= address < ram.tree + ram.length]
        assert all(offset + size <= len(tree) for offset, size in touched)
        completed = status == 0 and got["stop"] == clock.STOP
        detail = dict(original_instructions=got["instructions"],
                      original_accesses=len(got["accesses"]), stop=hex(got["stop"]),
                      strict=[dict(kind=s, pc=hex(pc),
                                   tree_offset=address - ram.tree if ram.tree <= address < ram.tree + ram.length else None,
                                   address=None if ram.tree <= address < ram.tree + ram.length else hex(address),
                                   width=width) for s, pc, address, width in strict],
                      tree_reads=len(touched), highest_tree_exclusive=max((a+n for a,n in touched), default=0))
        if completed:
            assert not strict and not got["pending"] and not got["architecture_events"]
            frame = got["frame"]
            assert frame["sp"] == c["sp"]
            assert frame["x"][19:30] == c["registers"][19:30]
            c.update(registers=frame["x"], sp=frame["sp"], initial_q=frame["q"],
                     initial_nzcv=frame["nzcv"] << 28)
    else:
        got = semantic(lib, c, tree)
        cells = ap.memory(got["blocks"])
        public = {address: value for address, value in cells.items() if join.public(address)}
        completed = got["status"] == 0
        detail = dict(status=got["status"], stop=hex(got["stop"]) if got["stop"] else None,
                      missing_required_property=got["required_property"],
                      strict=[dict(kind=s, pc=hex(pc), address=hex(address), width=width)
                              for s, pc, address, width in got["strict"]],
                      running_cpus=got["result"]["running_cpus"],
                      last_running_reg=got["result"]["last_running_reg"])
    assert all(cells[ram.tree + i] == byte for i, byte in enumerate(tree))
    numeric = lambda address, size: int.from_bytes(bytes(cells[address+i] for i in range(size)), "little")
    clocks = dict(zip(clock.FIELDS, [numeric(clock.CLOCK + offset, 8) for offset in range(0, 0xC8, 8)]))
    summary = dict(completed=completed, clock=clocks, soc_base=hex(numeric(clock.SOC + 0x38, 8)),
                   tree_bytes=len(tree), published_capacity=ram.length)
    c["blocks"] = got["blocks"]
    names = None
    if completed:
        c.update(entry=model.START)
        names, count, access, after = model.platform(c, actor, ram, tree, instructions, platform_lib)
        if actor == "target":
            detail["name_instructions"] = count
        detail["names"] = names
        return summary, detail, public, (access, after)
    return summary, detail, public, None


def main():
    OUT.mkdir(exist_ok=True, parents=True)
    kernel = ap.KC(join.KERNEL)
    case = model.load(join.ROOT / "exit/input.json.gz")
    template, markers = model.projected_file(case)
    instructions, copy_code = code(kernel), join.bind(kernel)
    outputs, publications = {}, {}
    with tempfile.TemporaryDirectory(prefix="monitor-platform-clock-") as temporary:
        platform_lib, copy_lib, lib = model.build(temporary), join.build(temporary), build(temporary)
        for actor in ("target", "C"):
            with closing(model.LoaderBacking(case["plan"])) as reader:
                ram = join.exits(case, actor, reader)
                original, publication, count = model.publication(
                    kernel, actor, ram, instructions, platform_lib, copy_code, copy_lib)
                c, declarations = declare(kernel, original)
                publications[actor] = publication, count
                outputs[actor] = {label: run(c, actor, ram, tree, instructions, lib, platform_lib)
                                  for label, tree in (("saved", ram.serialized), ("projected-template", template))}
    assert publications["target"][0] == publications["C"][0]
    checks = {}
    for label in ("saved", "projected-template"):
        target, own = outputs["target"][label], outputs["C"][label]
        assert target[0] == own[0], (label, "clock/SoC summary differs")
        if own[1]["status"] >= 0:
            assert target[1]["stop"] == own[1]["stop"], (label, "first stop differs")
            target_strict = [{key: value for key, value in row.items() if key != "tree_offset"}
                             for row in target[1]["strict"]]
            assert target_strict == own[1]["strict"], (label, "strict dependency differs")
        assert target[2] == own[2], (label, "clock public RAM differs")
        if target[0]["completed"]:
            assert target[3] == own[3], (label, "post-clock names accesses/RAM differ")
            assert target[1]["names"] == own[1]["names"], (label, "post-clock names differ")
        checks[label] = dict(target[0], original=target[1], C=own[1],
                             clock_public_RAM_equal=target[2] == own[2],
                             names_compared=target[3] is not None)
    report = dict(status="PASS_MONITOR_PLATFORM_CLOCK" if all(v["completed"] for v in checks.values())
                  else "EXACT_PLATFORM_CLOCK_DEPENDENCY", cases=checks,
                  source="positive/handoff/exit; each actor's own AP copy and PE publication",
                  PE_publication_instructions=publications["target"][1],
                  PE_publication_public_beats=len(publications["target"][0]),
                  template_length_markers=markers, cold_declarations=declarations,
                  call_boundary=[hex(clock.ENTRY), hex(clock.STOP)],
                  ABI="publication() preserved PE bases/SP; actual caller BL; C reuses the existing parser with its helper-input boundary",
                  difference="The previously omitted clock call now gates names. Both cases retain their first unmet input; name queries run only after an actual clock return",
                  tree_bytes_added=0, missing_bytes_zero_filled=0,
                  dependencies={name: metadata.version(name) for name in ("unicorn", "capstone")},
                  compiler="gcc; temporary shared libraries", hardware_operations=0)
    (OUT / "checks.json").write_text(json.dumps(report, indent=2) + "\n")
    print(report["status"], {label: dict(completed=row["completed"], soc_base=row["soc_base"],
          timebase=row["clock"]["timebase_frequency_hz"], stop=row["original"]["stop"])
          for label, row in checks.items()})


if __name__ == "__main__":
    main()
