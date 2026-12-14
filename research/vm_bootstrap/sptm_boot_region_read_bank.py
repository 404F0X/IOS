"""Retained, actor-local read-only register inputs for the region helper ABI.

RegionReads(saved).read(d, pc, word) projects one exact bound MRS onto d.cpu,
advances its PC, and records its own translated instruction fetch. No source
handle is recreated: all values come from this actor's saved software banks.
"""
from __future__ import annotations

import copy

import sptm_control_source as control
import sptm_io_owner_check as owner

source, stacks, f, A = owner.source, owner.stacks, owner.f, owner.A

SITES = {
    0x72A28: 0xD53EF808,
    0x72A30: 0xD53EFB28,
    0x72A3C: 0xD538B188,
    0x72A44: 0xD538B1A8,
    0x72B58: 0xD53CD048,
    0x72B68: 0xD538B188,
    0x72B84: 0xD538B1A8,
}
CONTROL_SITES = (0x72A3C, 0x72A44, 0x72B68, 0x72B84)
SOURCE_FIELDS = (
    "post_guard", "guarded_slots", "control_slots", "source_pin",
    "control_initializers_admitted", "shared_software_register_model",
)


def _encoding(word):
    return ((word >> 19) & 3, (word >> 16) & 7, (word >> 12) & 15,
            (word >> 8) & 15, (word >> 5) & 7)


def _u64(value, origin):
    if not isinstance(value, int) or not 0 <= value <= 0xFFFFFFFFFFFFFFFF:
        raise ValueError(("missing or invalid retained register", origin, value))
    return value


class RegionReads:
    """Read only the banks produced by the supplied actor's predecessor."""

    def __init__(self, saved):
        self.saved = saved
        self.source_fields = {key: copy.deepcopy(saved[key]) for key in SOURCE_FIELDS}
        guard = self.source_fields["post_guard"]
        assert guard["source"]["context"] == guard["backend"]["context"] == "SPTM"
        assert guard["source_pin"] == self.source_fields["source_pin"] == source.PIN
        self.status = _u64(self.source_fields["guarded_slots"]["GXF_STATUS_EL1"],
                           "guarded_slots.GXF_STATUS_EL1")
        self.host = source.RuntimeArchInputs(
            registers=copy.deepcopy(guard["host_registers"]),
            provenance="own retained region-helper m1n1 software HOST bank")
        self.standard = copy.deepcopy(saved["architecture"]["registers"])
        # Resolve the actual instruction encoding through the pinned m1n1
        # header parser, rather than selecting a similarly named ACC/EL12 bank.
        fields = {tuple(row["encoding"]): row for row in control.fields()}
        self.control_fields = {}
        for pc in CONTROL_SITES:
            encoding = _encoding(SITES[pc])
            if encoding not in fields:
                raise ValueError(("unexposed pinned control encoding", hex(pc), encoding))
            row = copy.deepcopy(fields[encoding])
            _u64(self.source_fields["control_slots"][row["name"]],
                 "control_slots." + row["name"])
            self.control_fields[pc] = row

    def read(self, d, pc, word):
        offset = pc - f.base(d.c)
        if offset not in SITES or word != SITES[offset]:
            raise ValueError(("unsupported region MRS", hex(offset), hex(word)))
        pa, path = stacks.live.translate(d, pc)
        raw = d.main_reader.read(pa, 4)
        assert raw == d.main_words[pc] and int.from_bytes(raw, "little") == word
        start = len(self.host.events)
        details = {}
        if offset == 0x72A28:
            name, value = "GXF_STATUS_EL1", self.status
            origin = "guarded_slots.GXF_STATUS_EL1"
        elif offset == 0x72A30:
            name = "TPIDR_GL2"
            origin = "post_guard.host_registers.SCXTNUM_EL1"
            # The original patcher's TPIDR_GL2 REMAP reads SCXTNUM_EL1.
            _u64(self.host.registers["SCXTNUM_EL1"], origin)
            value = self.host.event("mrs", "SCXTNUM_EL1", 0)
        elif offset == 0x72B58:
            name = "TPIDR_EL2"
            origin = "architecture.registers.tpidr_el2"
            value = self.standard["tpidr_el2"]
        else:
            field = self.control_fields[offset]
            name = field["name"]
            origin = "control_slots." + name
            value = self.source_fields["control_slots"][name]
            details = dict(source_encoding=copy.deepcopy(field["encoding"]),
                           source_header_line=field["source_header_line"])
        value = _u64(value, origin)
        d.cpu.reg_write(f.rid(word & 31), value)
        d.cpu.reg_write(A.UC_ARM64_REG_PC, pc + 4)
        d.pac_fetches.append(dict(pc=pc, physical=pa, word=raw.hex(), path=copy.deepcopy(path)))
        return dict(pc=pc, kind=12, word=word, operand=word,
            source_register=name, value=value, physical=pa, path=copy.deepcopy(path),
            origin=origin, known=True, source_pin=source.PIN,
            source_events=copy.deepcopy(self.host.events[start:]),
            shared_software_register_model=True, native_hardware_completion=False,
            **details)

    def carry(self, data):
        # Preserve only this actor's retained projections and append the new
        # read journal. The CPU/RAM output remains the caller's own data.
        for key, value in self.source_fields.items():
            data[key] = copy.deepcopy(value)
        data["post_guard"]["host_events"].extend(copy.deepcopy(self.host.events))
        data.update(actual_main=False, function_ABI=True, main_caller_connected=False)
        return data
