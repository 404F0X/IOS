"""Extend each late J717AP debug publisher through ordinary metadata code.

The actual saved frame is used at75E78, without supplying X8/X19/X20.
Stops before the first required-property call; no guarded constructor entry,
privileged instructions, signing operations or helper returns are simulated.
"""
import ctypes as C
import json
from pathlib import Path
import subprocess
import tempfile

import capstone
import unicorn as uc
from unicorn import arm64_const as arm
import pmap_bootstrap_arm_debug_check as producer

HERE = Path(__file__).resolve().parent
Q = HERE.parents[3]
PUBLISHER = Q / producer.PUBLISHER
OUT = Q / "sptm-boot-region-transition-live/monitor-preamble"
ENTRY, CALL, FALLBACK, LINEAR = 0x75E78, 0x75EFC, 0x75EE0, 0x76114
U = C.c_uint64


class State(C.Structure):
    _fields_ = [("x", U * 31)] + [(key, U) for key in ("known_mask", "sp", "nzcv")] + [
        ("sp_known", C.c_uint), ("nzcv_known", C.c_uint)]


class Result(C.Structure):
    _fields_ = [(key, U) for key in "stop missing width reads writes pending_target return_pc".split()] + [
        ("arguments", U * 2), ("status", C.c_uint)]


Read = C.CFUNCTYPE(C.c_int, C.c_void_p, U, U, C.c_uint, C.POINTER(U))
Write = C.CFUNCTYPE(C.c_int, C.c_void_p, U, U, C.c_uint, U)


class Bus(C.Structure):
    _fields_ = [("opaque", C.c_void_p), ("read", Read), ("write", Write)]


def write(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def state(saved, actor):
    source = saved["frame"] if actor == "target" else saved["final_state"]
    result = State()
    result.x[:] = source["x"]
    result.known_mask = source.get("known_mask", (1 << 31) - 1)
    result.sp, result.nzcv = source["sp"], source["nzcv"]
    result.sp_known = source.get("sp_known", 1)
    result.nzcv_known = source.get("nzcv_known", 1)
    return result


class View:
    """Private byte delta over read-only saved physical projection."""
    def __init__(self, ram):
        self.ram, self.delta, self.events = ram, {}, []

    def read(self, pc, address, width):
        raw = bytearray(self.ram.read(address, width, "ordinary preamble read"))
        for index in range(width):
            raw[index] = self.delta.get(address + index, raw[index])
        raw = bytes(raw)
        self.events.append(["r", pc, address, width, raw.hex()])
        return raw

    def store(self, pc, address, raw):
        self.delta.update(enumerate(raw, address))
        self.events.append(["w", pc, address, len(raw), raw.hex()])


def original(base, ram, initial, code):
    view = View(ram)
    u = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
    u.ctl_set_cpu_model(arm.UC_CPU_ARM64_MAX)
    u.mem_map(base, 0xC0000)
    u.mem_write(base + ENTRY, code)
    for index, value in enumerate(initial.x):
        u.reg_write(arm.UC_ARM64_REG_X0 + index if index < 29 else
                    (arm.UC_ARM64_REG_X29 if index == 29 else arm.UC_ARM64_REG_X30), value)
    u.reg_write(arm.UC_ARM64_REG_SP, initial.sp)
    u.reg_write(arm.UC_ARM64_REG_NZCV, initial.nzcv << 28)
    trace = []

    def instructions(m, pc, width, _):
        assert width == 4
        if pc - base in (CALL, FALLBACK, LINEAR):
            m.emu_stop()
            return
        assert base + ENTRY <= pc < base + CALL
        trace.append(pc)

    def memory(m, operation, address, width, value, _):
        pc = m.reg_read(arm.UC_ARM64_REG_PC)
        if operation == uc.UC_MEM_READ:
            m.mem_write(address, view.read(pc, address, width))
        else:
            assert address == base + 0xA5038 and width == 8
            view.store(pc, address, (value & ((1 << (8 * width)) - 1)).to_bytes(width, "little"))

    u.hook_add(uc.UC_HOOK_CODE, instructions)
    u.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, memory)
    u.emu_start(base + ENTRY, base + CALL, count=2000)
    end = State()
    for index in range(31):
        register = arm.UC_ARM64_REG_X0 + index if index < 29 else (
            arm.UC_ARM64_REG_X29 if index == 29 else arm.UC_ARM64_REG_X30)
        end.x[index] = u.reg_read(register)
    end.sp, end.nzcv = u.reg_read(arm.UC_ARM64_REG_SP), u.reg_read(arm.UC_ARM64_REG_NZCV) >> 28
    return end, u.reg_read(arm.UC_ARM64_REG_PC), view, trace


def reference(fn, base, ram, initial):
    view, errors = View(ram), []

    @Read
    def read(_, pc, address, width, output):
        try:
            output[0] = int.from_bytes(view.read(pc, address, width), "little")
            return 1
        except Exception as error:
            errors.append(repr(error))
            return 0

    @Write
    def store(_, pc, address, width, value):
        if address != base + 0xA5038 or width != 8:
            errors.append((hex(address), width))
            return 0
        view.store(pc, address, value.to_bytes(width, "little"))
        return 1

    bus, result, end = Bus(None, read, store), Result(), State()
    status = fn(C.byref(bus), base, C.byref(initial), C.byref(result), C.byref(end))
    assert not errors, errors
    assert status == result.status
    return end, result, view


def load_preamble(actor):
    """Return this actor's saved verified partial metadata result.

    ``args_writes`` is an address/data patch list for a new offline view.
    It contains only completed actual stores. ``ready_for_shared`` remains
    false at the real helper dependency; no76024 entry frame is invented.
    """
    if actor not in ("target", "C"):
        raise ValueError("actor must be 'target' or 'C'")
    report = producer.load(OUT / "checks.json")
    assert report["status"] == "PASS_MONITOR_PREAMBLE_PARTIAL"
    return report["actors"][actor]


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    write(OUT / "experiment.json", dict(
        hypothesis="The ordinary75E78 suffix can consume each own saved debug-publish frame "
                   "and physical bytes without supplying X8/X19/X20, and publish the first descriptor field.",
        expected="Exact ordinary instruction/data agreement through the first real helper dependency.",
        explicit_assumptions=["Retain the existing explicit constructor-fragment ABI; actual_main=false.",
                              "Unicorn uses a sparse-VA data view whose reads come from this actor's saved roots.",
                              "Stopping before a call supplies no callee result or successful return."],
        previous_guest_words_reexecuted=0))
    case = producer.load(PUBLISHER / "input.json.gz")
    base = producer.monitor.base(case)
    asset = HERE.parent.parent.parent / "recovered-artifacts/firmware/sptm.t8132.release.im4p.payload"
    raw = asset.read_bytes()
    expected_code = raw[ENTRY - 0x4000:CALL - 0x4000]
    disassembler = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    source = dict(firmware=str(asset), file_range=[ENTRY - 0x4000, CALL - 0x4000],
                  words=[dict(offset=hex(item.address), bytes=item.bytes.hex(),
                              instruction=item.mnemonic + " " + item.op_str)
                         for item in disassembler.disasm(expected_code, ENTRY)])
    write(OUT / "source.json", source)
    reports = {}
    with tempfile.TemporaryDirectory(prefix="monitor-preamble-") as temporary:
        library_path = Path(temporary) / "preamble.so"
        command = ["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
                   str(HERE / "monitor_preamble.c"), "-o", str(library_path)]
        build = subprocess.run(command, capture_output=True, text=True)
        (OUT / "build.log").write_text(" ".join(command) + "\n" + build.stdout + build.stderr)
        assert build.returncode == 0, build.stderr
        library = C.CDLL(str(library_path))
        fn = library.vm_monitor_preamble
        fn.argtypes = [C.POINTER(Bus), U, C.POINTER(State), C.POINTER(Result), C.POINTER(State)]
        fn.restype = C.c_int
        for actor, relative in (("target", "target.json.gz"), ("C", "C-v1/C.json.gz")):
            path = PUBLISHER / relative
            saved = producer.load(path)
            initial = state(saved, actor)
            assert saved.get("stop", saved.get("result", {}).get("stop")) == base + ENTRY
            assert saved["actual_main"] is False
            ram = producer.Projection(case, saved, path)
            try:
                code = ram.read(base + ENTRY, CALL - ENTRY, "exact original ordinary code")
                assert code == expected_code
                target, stop, target_view, trace = original(base, ram, initial, code)
                own, result, own_view = reference(fn, base, ram, initial)
                assert stop == result.stop
                assert target_view.events == own_view.events
                assert target_view.delta == own_view.delta
                known = [index for index in range(31) if own.known_mask >> index & 1]
                assert all(target.x[index] == own.x[index] for index in known)
                assert (target.sp, target.nzcv) == (own.sp, own.nzcv)
                assert own.x[19] == initial.x[19]
                assert own.x[20] == base + 0x5B000
                assert result.reads + result.writes == len(own_view.events)
                assert result.status == 0 and stop == base + CALL
                assert result.pending_target == base + 0x72858
                assert own.x[0] == base + 0x66FE and own.x[1] == 1
                assert result.writes == 1
                args_writes = [dict(address=hex(address), offset=hex(address - base - 0xA5018),
                                    data=data, instruction=hex(pc))
                               for mode, pc, address, width, data in own_view.events if mode == "w"]
                write(OUT / (actor + "-execution.json"), dict(
                    trace=[hex(pc) for pc in trace], accesses=own_view.events,
                    original_C_equal=True, known_GPRs_compared=known,
                    final_known_GPRs={str(i): hex(own.x[i]) for i in known},
                    SP=hex(own.sp), NZCV=own.nzcv, own_physical_reads=ram.reads))
                reports[actor] = dict(source=str(path), entry=hex(base + ENTRY), stop=hex(stop),
                                     original_words=len(trace), ordered_accesses=len(own_view.events),
                                     reads=result.reads, writes=result.writes, args_writes=args_writes,
                                     derived_registers={"20": hex(own.x[20])},
                                     inherited_X19=hex(own.x[19]),
                                     required_constructor_X19=hex(base + 0x59000),
                                     pending=dict(instruction=hex(stop), target=hex(result.pending_target),
                                                  return_pc=hex(result.return_pc),
                                                  arguments=[hex(value) for value in result.arguments],
                                                  property="TXM-ro", call_executed=False),
                                     ready_for_shared=False, actual_main=False)
            finally:
                ram.close()
    comparable = lambda record: {key: value for key, value in record.items() if key != "source"}
    assert comparable(reports["target"]) == comparable(reports["C"])
    report = dict(status="PASS_MONITOR_PREAMBLE_PARTIAL", actors=reports,
                  scope="ordinary metadata75E78 continuation of each own late debug publisher",
                  boundary="75EFC -> required-property72858, not executed;76024 not reached",
                  earlier_dependency="Full75E14 starts with guarded system-register reads at75E18/75E20. "
                                     "Their inputs and earlier constructor prologue are not supplied by debug-publish. "
                                     "X19's75E48 initialization has not executed in that component frame.",
                  retained_assumptions=producer.load(OUT / "experiment.json")["explicit_assumptions"],
                  previous_guest_words_reexecuted=0, old_scripts_modified=False)
    write(OUT / "checks.json", report)
    sample = reports["target"]
    print(report["status"], sample["original_words"], sample["ordered_accesses"],
          sample["args_writes"], sample["pending"])


if __name__ == "__main__":
    main()
