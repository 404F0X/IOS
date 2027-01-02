"""Bind ordinary tunable callbacks and their unsorted compiler declarations."""
from __future__ import annotations

import struct

from pmap_bootstrap_cpu_selection_check import B, boot, save, section

ENTRY, RETURN, SPEC = B + 0x8730E98, B + 0x8730CF4, B + 0xAB24E30
SPECS = (SPEC, B + 0xAB26610, B + 0xAB265E0)
CACHE_BASE = B + 0x7004000


def bind(k, out, addresses=SPECS):
    """Return exact code and cold compiler-only bytes; BootArgs stays live."""
    out.mkdir(parents=True, exist_ok=True)
    words, decoded, receipt = boot.dt.vr.source(k, [ENTRY, B + 0x870136C, B + 0x7FC6950])
    cold, specs = {}, []
    for address in addresses:
        raw, proof = section(k, address, 24)
        spec = bytearray(raw)
        relocations = []
        for offset in (0, 8):
            word = struct.unpack_from("<Q", raw, offset)[0]
            assert word and not word >> 63 and not (word >> 30 & 3)
            assert (word >> 32 & 0x7FFFF) == 0
            target = CACHE_BASE + (word & 0x3FFFFFFF)
            struct.pack_into("<Q", spec, offset, target)
            relocations.append(dict(field=address + offset, raw=hex(word), target=target,
                                    auth=0, key=0, address_diversity=0, diversity=0))
        name, variable, width = struct.unpack_from("<QQI", spec)
        assert spec[21] in (0, 1)
        _, bounds = section(k, name, 1)
        block, _ = section(k, name, min(256, int(bounds["end"], 16) - name))
        text = block[:block.index(0) + 1]
        cold.update(enumerate(spec, address))
        cold.update(enumerate(text, name))
        specs.append(dict(address=address, raw=raw.hex(), data=spec.hex(), source=proof,
                          relocations=relocations, name=text[:-1].decode(), name_address=name,
                          variable=variable, width=width, is_bool=spec[20], is_str=spec[21]))
    save(out / "tunable-source.json", dict(
        build="21G93", entry=ENTRY, return_pc=RETURN,
        specs=specs,
        live_BootArgs_pointer=B + 0x7AD5568,
        compiler_constants_only=True,
        public=["osfmk/kern/startup.c:284..302", "pexpert/gen/bootargs.c:61..199"],
        functions=receipt["functions"],
        words=[[pc, data.hex(), *decoded[pc]] for pc, data in sorted(words.items())],
        supported="ordinary and string tunables with scalar nonmatching bootarg tokens",
        unsupported="aligned/vector strncmp, matching-name value parser; strict stop at next actual PC"))
    return words, decoded, cold
