"""Bind panic_init's UUID prefix and precisely consumed immutable/cold bytes."""
from __future__ import annotations

import struct

from pmap_bootstrap_cpu_selection_check import B, boot, save, section

ENTRY, UUID, STOP = B + 0x872CEB0, B + 0x85CB5D0, B + 0x8497994
HEADER, UUID_SLOT = B + 0x700C000, B + 0xAB56B10
UUID_STRING, FORMAT = B + 0xAB9A308, B + 0x70A2108


def bind(k, out):
    """Return (words, decoded, cold), keeping code and Mach-O data separate.

    Cold contains only bytes consumed/overwritten before snprintf's entry:
    ncmds, traversed cmd/cmdsize fields, the UUID payload and kernel_uuid's
    eight-byte cold slot. Existing stack backing and the live stack guard are
    caller inputs. snprintf's format string and destination storage are deferred
    until the formatting component actually consumes them.
    """
    out.mkdir(parents=True, exist_ok=True)
    words, decoded, receipt = boot.dt.vr.source(k, [ENTRY, UUID])
    spans = ((ENTRY, B + 0x872CF1C), (UUID, B + 0x85CB654))
    words = {pc: raw for pc, raw in words.items() if any(lo <= pc < hi for lo, hi in spans)}
    decoded = {pc: decoded[pc] for pc in words}

    member = k.members["com.apple.kernel"]
    offset = member["header"]
    assert member["va"] == HEADER
    assert struct.unpack_from("<I", k.raw, offset)[0] == 0xFEEDFACF
    ncmds, sizeofcmds = struct.unpack_from("<II", k.raw, offset + 0x10)
    cold, declarations, visited = {}, [], []

    def raw_header(relative, size, role):
        data = k.raw[offset + relative:offset + relative + size]
        assert len(data) == size and 0 <= relative <= 32 + sizeofcmds - size
        address = HEADER + relative
        cold.update(enumerate(data, address))
        declarations.append(dict(address=address, bytes=size, data=data.hex(), role=role,
                                 source=dict(member=member["name"], file_offset=offset + relative,
                                             kind="Mach-O header/load-command data; not code")))

    raw_header(0x10, 4, "actual mach_header_64.ncmds")
    position, uuid_pointer, uuid_bytes = 32, None, None
    for index in range(ncmds):
        assert position + 8 <= 32 + sizeofcmds
        command, size = struct.unpack_from("<II", k.raw, offset + position)
        assert size >= 8 and position + size <= 32 + sizeofcmds
        raw_header(position, 4, "load_command.cmd read by 872CEE4")
        visited.append(dict(index=index, address=HEADER + position, command=command, size=size))
        if command == 0x1B:
            assert size >= 24
            raw_header(position + 8, 16, "actual LC_UUID payload read bytewise by uuid_unparse_upper")
            uuid_pointer = HEADER + position + 8
            uuid_bytes = k.raw[offset + position + 8:offset + position + 24]
            break
        raw_header(position + 4, 4, "load_command.cmdsize read by 872CEF0")
        position += size
    assert uuid_pointer is not None, "normal target kernel must contain LC_UUID"

    slot, proof = section(k, UUID_SLOT, 8)
    assert slot == bytes(8) and proof["zero_fill"]
    cold.update(enumerate(slot, UUID_SLOT))
    declarations.append(dict(address=UUID_SLOT, bytes=8, data=slot.hex(), source=proof,
                             role="kernel_uuid cold declaration; 872CF0C produces its pointer"))
    save(out / "uuid-source.json", dict(
        build="21G93", entry=ENTRY, stop=STOP, returned=False,
        public=["osfmk/kern/debug.c:399..452", "libkern/uuid/uuid.c:178..193"],
        functions=receipt["functions"],
        words=[[pc, raw.hex(), *decoded[pc]] for pc, raw in sorted(words.items())],
        declarations=declarations, declared_bytes=len(cold),
        header=dict(address=HEADER, file_offset=offset, ncmds=ncmds, sizeofcmds=sizeofcmds,
                    traversed_commands=visited),
        expected_uuid_pointer=uuid_pointer, expected_uuid_bytes=uuid_bytes.hex(),
        expected_snprintf=dict(x0=UUID_STRING, x1=37, x2=FORMAT, x30=B + 0x85CB654,
                               sp_delta=-0x100, variadic_words=list(uuid_bytes)),
        inherited_inputs=dict(stack_guard=B + 0xAB4D000,
                              writable_stack="incoming SP-0x100 .. incoming SP; retain own caller bytes/origins"),
        deferred_until_snprintf=[dict(address=FORMAT, role="immutable UUID uppercase format string"),
                                 dict(address=UUID_STRING, bytes=37, role="kernel_uuid_string output storage")],
        successful_callee_services=0, formatting_executed=False,
        runtime_guard_or_CPU_data_redeclared=False))
    return words, decoded, cold
