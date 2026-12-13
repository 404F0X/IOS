"""Materialize only the unsorted startup table in the current software IA domain."""
from __future__ import annotations

import argparse
import ctypes as C
import struct
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pmap_bootstrap_timebase_check as timebase
from pmap_bootstrap_cpu_selection_check import B, KC, cpu, load, save, section

HERE = Path(__file__).resolve().parent
TABLE, END, CURSOR = B + 0xAC6F258, B + 0xAC7F728, B + 0xAC15B18
CACHE_BASE = B + 0x7004000
SIGN_PC = B + 0x814FA5C
Sign = C.CFUNCTYPE(C.c_int, C.c_void_p, C.c_uint64, C.c_uint64, C.POINTER(C.c_uint64))


class Result(C.Structure):
    _fields_ = [(name, C.c_uint64) for name in (
        "records", "functions", "arguments", "null_arguments", "sign_requests", "failed_offset")]


class Signer:
    """Each actor owns a fresh configured software CPU and its own PAC cache."""
    def __init__(self, parameters, word):
        self.machine = SimpleNamespace()
        timebase.pte.configure(self.machine, parameters)
        self.parameters, self.word = parameters, word
        self.cache, self.events, self.requests = {}, [], 0
        self.error = None

    def sign(self, pointer, modifier):
        self.requests += 1
        pair = pointer, modifier
        if pair not in self.cache:
            self.cache[pair] = timebase.sign(self.machine, self.parameters, SIGN_PC,
                                             self.word, pointer, modifier, self.events)
        return self.cache[pair]

    def callback(self):
        @Sign
        def invoke(_, pointer, modifier, output):
            try:
                output[0] = self.sign(pointer, modifier)
                return 1
            except Exception as error:
                self.error = repr(error)
                return 0
        return invoke

    def summary(self):
        return dict(sign_requests=self.requests, actual_PACIA_instructions=len(self.events),
                    cached_requests=self.requests - len(self.events),
                    distinct_pointer_modifier_pairs=len(self.cache))


def original(raw, relocations, signer):
    data = bytearray(raw)
    functions = arguments = 0
    fields = set()
    for item in relocations:
        # Historical materialized pointers and all sorted outputs are ignored.
        field, fixup = int(item["field"], 16), item["format8"]
        offset = field - TABLE
        assert 0 <= offset <= len(raw) - 8 and offset % 24 in (8, 16)
        assert field not in fields
        fields.add(field)
        assert int.from_bytes(raw[offset:offset + 8], "little") == fixup["raw"]
        value = fixup["target"]
        if fixup["auth"]:
            assert offset % 24 == 8
            assert (fixup["key"], fixup["addrdiv"], fixup["diversity"]) == (0, 0, 0x2ABE)
            value = signer.sign(value, fixup["diversity"])
            functions += 1
        else:
            assert offset % 24 == 16
            assert (fixup["key"], fixup["addrdiv"], fixup["diversity"]) == (0, 0, 0)
            arguments += 1
        struct.pack_into("<Q", data, offset, value)
    assert functions == 2782 and arguments == 2719
    assert all(TABLE + row * 24 + 8 in fields for row in range(2782))
    nulls = [row for row in range(2782) if TABLE + row * 24 + 16 not in fields]
    assert len(nulls) == 63 and all(raw[row * 24 + 16:row * 24 + 24] == bytes(8) for row in nulls)
    return bytes(data)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--q", type=Path, default=Path("../.."))
    p.add_argument("--kernel", type=Path, default=Path("../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload"))
    args = p.parse_args()
    root = args.q / "pmap-bootstrap-defaults/phystokv/zero/thread/cpu-entries/linear/cpu-selection"
    out = root / "startup-table"
    own = out / "C-v1"
    own.mkdir(parents=True, exist_ok=True)
    save(out / "experiment.json", dict(
        hypothesis="original format8 startup declarations and independent C raw-word decoding produce the same unsorted table in this arm_init software IA-zero EnIA domain",
        expected="66768 identical bytes, 2782 signed functions, 2719 rebased arguments, 63 null arguments; actual cursor static declaration decodes to table start",
        reject="mismatching raw fixup, unsupported type, signing failure or byte mismatch",
        qsort_executed=False, previous_runtime_reexecuted=False))
    parameters_path = root / "timebase/ten-running6-arm-io/early-trace/software-counter/input.json.gz"
    parameters = load(parameters_path)
    assert parameters["callback_signing"] == "software-APIA-zero-EnIA"
    kernel = KC(args.kernel)
    raw, table_source = section(kernel, TABLE, END - TABLE)
    assert len(raw) == 66768 and table_source["section"] == "__init_entry_set"
    cursor_raw, cursor_source = section(kernel, CURSOR, 8)
    declaration = load(args.q / "typed-startup-cursor/source.json")["cursor_declaration"]
    assert declaration["raw"] == cursor_raw.hex()
    fixup = declaration["format8"]
    assert fixup["auth"] == 0 and fixup["target"] == TABLE
    assert fixup["raw"] == int.from_bytes(cursor_raw, "little")
    word = int.from_bytes(kernel.word(SIGN_PC)[0], "little")
    assert word == 0xDAC10230
    relocations = load(args.q / "typed-startup-cursor/table-format8.json.gz")
    ts = Signer(parameters, word)
    target = original(raw, relocations, ts)
    (out / "target.bin").write_bytes(target)

    so = own / "startup-table.so"
    built = subprocess.run(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", str(HERE / "pmap_bootstrap_startup_table.c"), "-o", str(so)], capture_output=True, text=True)
    (own / "build.log").write_text(built.stdout + built.stderr)
    assert not built.returncode, built.stderr
    lib = C.CDLL(str(so.resolve()))
    lib.vm_boot_startup_table.argtypes = [C.c_void_p, C.c_size_t, C.c_uint64, Sign, C.c_void_p, C.c_void_p, C.POINTER(Result)]
    lib.vm_boot_startup_cursor.argtypes = [C.c_void_p, C.c_uint64, C.POINTER(C.c_uint64)]
    cs = Signer(parameters, word)
    callback, result = cs.callback(), Result()
    data = C.create_string_buffer(len(raw))
    status = lib.vm_boot_startup_table(raw, len(raw), CACHE_BASE, callback, None, data, C.byref(result))
    assert status == 0, (status, result.failed_offset, cs.error)
    reference = bytes(data)
    (own / "C.bin").write_bytes(reference)
    assert reference == target
    cursor = C.c_uint64()
    assert lib.vm_boot_startup_cursor(cursor_raw, CACHE_BASE, C.byref(cursor)) == 0
    assert cursor.value == TABLE
    assert all(target[at:at + 8] == raw[at:at + 8] for at in range(0, len(raw), 24))
    counts = {name: getattr(result, name) for name, _ in Result._fields_}
    assert (result.records, result.functions, result.arguments, result.null_arguments, result.sign_requests) == (2782, 2782, 2719, 63, 2782)
    source = dict(build="21G93", table=dict(address=hex(TABLE), end=hex(END), bytes=len(raw), records=2782, stride=24, source=table_source),
                  cursor_declaration=dict(address=hex(CURSOR), raw=cursor_raw.hex(), format8=fixup, source=cursor_source,
                                          decoded_C=hex(cursor.value), public="osfmk/kern/startup.c:213 startup_entry_cur = startup_entries"),
                  format8_source=str(args.q / "typed-startup-cursor/table-format8.json.gz"),
                  recipient_signing=dict(profile="software-APIA-zero-EnIA", parameters_source=str(parameters_path),
                                         instruction_PC=hex(SIGN_PC), instruction_word=hex(word),
                                         key="IA", address_diversity=0, diversity="0x2abe", cache_base=hex(CACHE_BASE)),
                  original="raw KC bytes with existing exact format8 membership/decoded targets; PACIA executed on recipient software CPU",
                  C="raw KC bytes decoded in independent C; separate recipient software CPU and separate signature cache",
                  record_order="original compiler order, scalar fields unchanged", qsort_executed=False,
                  sorted_output_or_historical_materialized_pointers_consumed=False)
    save(out / "source.json", source)
    checks = dict(status="PASS", equal_bytes=len(raw), result=counts, cursor=hex(cursor.value),
                  target=ts.summary(), C=cs.summary(), sorted=False,
                  target_RAM_or_signed_table_imported_into_C=False)
    save(own / "checks.json", checks)
    print(checks)


if __name__ == "__main__":
    main()
