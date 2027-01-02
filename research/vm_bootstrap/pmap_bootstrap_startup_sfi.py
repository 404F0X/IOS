"""Bind the actual SFI registrations and early SMR domain declarations."""
from __future__ import annotations

import struct

from pmap_bootstrap_cpu_selection_check import B, boot, save, section

SFI, SMR = B + 0x873090C, B + 0x87309B8
CLASSES, CACHE_BASE = B + 0xAB56280, B + 0x7004000
# bind populates these from its selected actual startup records.
SIGN_FIXUPS: dict[int, dict[str, int]] = {}
MUTABLE_STORAGE: tuple[tuple[int, int], ...] = ()


def materialize(cold, sign):
    """Return this actor's cold bytes using sign(pointer, modifier).

    The caller must use its actual software APIA-zero EnIA signer. bind leaves
    each authenticated field absent, so encoded format8 words cannot enter RAM.
    Call separately for the original and C actors, before merging with live RAM.
    """
    result = dict(cold)
    for field, fixup in sorted(SIGN_FIXUPS.items()):
        assert not any(field + j in result for j in range(8))
        value = sign(fixup["pointer"], fixup["modifier"])
        assert isinstance(value, int) and 0 <= value < 1 << 64
        result.update(enumerate(struct.pack("<Q", value), field))
    return result


def _format8(raw):
    assert raw and (raw >> 30) & 3 == 0, "unsupported format8 cache level"
    auth = raw >> 63
    if auth:
        key, addrdiv, diversity = (raw >> 49) & 3, (raw >> 48) & 1, (raw >> 32) & 0xFFFF
    else:
        assert (raw >> 32) & 0x7FFFF == 0, "unsupported unauthenticated format8 high bits"
        key = addrdiv = diversity = 0
    return dict(raw=raw, pointer=CACHE_BASE + (raw & 0x3FFFFFFF), auth=auth,
                key=key, addrdiv=addrdiv, modifier=diversity,
                next=(raw >> 51) & 0xFFF)


def bind(k, out, rows):
    """Return (words, decoded, cold) for matching rows 193..240.

    rows maps record index to (subsystem, rank, function, argument). Function
    selection uses its low 32 bits. Call materialize separately for each actor;
    then fill only missing mutable bytes and require immutable overlaps to agree.
    startup_phase and current thread/CPU state must come from their producers.
    """
    global MUTABLE_STORAGE
    out.mkdir(parents=True, exist_ok=True)
    SIGN_FIXUPS.clear()
    selected = [(index, *row) for index, row in sorted(rows.items())
                if row[2] & 0xFFFFFFFF in (SFI & 0xFFFFFFFF, SMR & 0xFFFFFFFF)]
    words, decoded, source = boot.dt.vr.source(k, [SFI, SMR])
    assert len(words) == 43 + 54 and max(words) == B + 0x8730A8C
    cold, declarations, records, mutable = {}, [], [], set()

    def declare(address, data, proof, role):
        for offset, value in enumerate(data):
            field = address + offset
            assert field not in cold or cold[field] == value
            cold[field] = value
        declarations.append(dict(address=address, bytes=len(data), data=data.hex(),
                                 role=role, source=proof))

    for index, subsystem, rank, function, argument in selected:
        assert 193 <= index <= 240
        record = dict(record=index, subsystem=subsystem, rank=rank,
                      function=function, argument=argument)
        if function & 0xFFFFFFFF == SFI & 0xFFFFFFFF:
            raw, proof = section(k, argument, 32)
            class_id = struct.unpack_from("<I", raw)[0]
            assert class_id < 17
            data, fixups = bytearray(raw), []
            for offset in (8, 16, 24):
                field = argument + offset
                fixup = _format8(struct.unpack_from("<Q", raw, offset)[0])
                fixups.append(dict(field=field, **fixup))
                if offset == 8:
                    assert (fixup["auth"], fixup["key"], fixup["addrdiv"], fixup["modifier"]) == (1, 0, 0, 0xD507)
                    exported = {key: fixup[key] for key in ("pointer", "modifier", "key", "addrdiv", "raw")}
                    assert field not in SIGN_FIXUPS or SIGN_FIXUPS[field] == exported
                    SIGN_FIXUPS[field] = exported
                else:
                    assert not fixup["auth"]
                    struct.pack_into("<Q", data, offset, fixup["pointer"])
            # Retain actual compiler padding, rebase unauthenticated pointers,
            # and leave the authenticated continuation absent until signed.
            declare(argument, data[:8], proof, "immutable SFI class_id and compiler padding")
            declare(argument + 16, data[16:], proof, "immutable rebased SFI name/ledger pointers")
            declarations.append(dict(address=argument, bytes=32, raw=raw.hex(),
                                     role="original format8 SFI registration declaration",
                                     source=proof, fixups=fixups,
                                     continuation_storage="absent until actor-specific materialize"))
            state_address = CLASSES + class_id * 0x60
            state, state_proof = section(k, state_address, 0x60)
            assert state_proof["zero_fill"] and state == bytes(0x60)
            declare(state_address, state, state_proof, "mutable SFI class state compiler declaration")
            mutable.add((state_address, 0x60))
            record.update(kind="sfi_class_register", class_id=class_id, state=state_address,
                          writes=[[state_address + 0x24, 4, 0], [state_address + 0x28, 4, 1],
                                  [state_address + 0x48, 8, "actor-signed continuation"],
                                  [state_address + 0x50, 8, fixups[1]["pointer"]],
                                  [state_address + 0x58, 8, fixups[2]["pointer"]]])
        else:
            data, proof = section(k, argument, 64)
            assert struct.unpack_from("<QQQ", data) == (2, 2, 0)
            declare(argument, data, proof, "mutable SMR domain actual 64-byte compiler initializer")
            mutable.add((argument, 64))
            record.update(kind="__smr_domain_init", normal_store=argument + 0x10,
                          normal_value="argument + 0x20 - sign_extend(cpu_number_u16) * 0x80")
        records.append(record)
    MUTABLE_STORAGE = tuple(sorted(mutable))
    save(out / "sfi-source.json", dict(
        build="21G93", entries=dict(sfi_class_register=SFI, __smr_domain_init=SMR),
        runtime_return="inherited caller X30, normally K+8730CF4",
        public=["osfmk/kern/sfi.c:194..224", "osfmk/kern/smr.c:534..554",
                "osfmk/kern/smr.h:823..845"],
        functions=source["functions"], records=records, declarations=declarations,
        declared_bytes_before_signing=len(cold),
        signing=dict(profile="software-APIA-zero-EnIA", callback="materialize(cold, sign(pointer, modifier))",
                     fields=[[field, fixup] for field, fixup in sorted(SIGN_FIXUPS.items())],
                     authenticated_fields_present_before_materialize=False),
        mutable_storage=MUTABLE_STORAGE,
        mutable_overlap_policy="fill missing bytes only; retain existing live bytes and typed origins",
        immutable_overlap_policy="require existing bytes to match materialized actual KC declarations",
        inherited_dependencies=dict(startup_phase=B + 0x7A92E04, TPIDR_EL1="actual current thread",
                                    thread_CpuDatap_offset=0x1A0, cpu_number_offset=0,
                                    cpu_number_width=2, cpu_number_signed=True),
        architecture_actions=[dict(kind=17, operation="PACIBSP"),
                              dict(kind=18, operation="RETAB"),
                              dict(kind=8, pc=B + 0x8730A04, word=0xD538D088,
                                   operation="MRS TPIDR_EL1")],
        external_boundaries=dict(panic=B + 0x872D078,
                                 late_small_permanent_allocation=B + 0x8085140,
                                 late_large_kernel_memory_allocation=B + 0x80C8148),
        normal_phase=0, supplied_allocation_results=0,
        words=[[pc, value.hex(), *decoded[pc]] for pc, value in sorted(words.items())]))
    return words, decoded, cold
