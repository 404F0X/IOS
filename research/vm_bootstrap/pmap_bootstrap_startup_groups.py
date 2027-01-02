"""Bind LOCKS startup declarations directly from the 21G93 kernelcache."""
from __future__ import annotations

import struct

from pmap_bootstrap_cpu_selection_check import B, boot, save, section

CACHE_BASE = B + 0x7004000
INIT, ATTR, GROUP = (B + x for x in (0x872FF20, 0x872FEF0, 0x872FFA0))
CONSTRUCT, COMPACT = B + 0x802B5D0, B + 0x7FFD9F0
TABLE = B + 0xAB2C338
GROUP_DEFAULT, ATTR_DEFAULT, OPTIONS = (B + x for x in (0x79D1C48, 0x79D1CC0, 0x79D1D08))
COMPAT_GROUP, COMPAT_NAME = B + 0xABC58D4, B + 0x704E333
GROUPS: list[dict] = []
ATTRS: list[dict] = []
MUTABLE_STORAGE: tuple[tuple[int, int], ...] = ()


def _pointer(raw):
    """Decode only an actual unauthenticated, cache-level-zero format8 word."""
    assert raw and not raw >> 63 and (raw >> 30) & 0x1FFFFF == 0
    return CACHE_BASE + (raw & 0x3FFFFFFF)


def _ranges(rows):
    """Union exact declared mutable bytes, without bridging undeclared gaps."""
    merged = []
    for start, size in sorted(rows):
        end = start + size
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return tuple((start, end - start) for start, end in merged)


def bind(k, out, rows):
    """Return (words, decoded, cold), populating GROUPS/ATTRS for these rows.

    For addresses in MUTABLE_STORAGE, admit missing bytes only and retain live
    values and typed origins. All other overlaps must agree with cold exactly.
    The caller supplies the shared string helper/loop code, phase, guard, and
    stack. No accepted ancestor RAM is imported into these declarations.

    GROUPS fields: index, spec, variable, name, flags, default_flags_address.
    flags is the compiler's additional flags; the compatibility row uses None
    because its actual initializer derives the effective flags from live LcksOpts.
    ATTRS fields: index, spec, variable, set_flags, clear_flags, default_flags_address.
    """
    global MUTABLE_STORAGE
    out.mkdir(parents=True, exist_ok=True)
    assert set(rows) == set(range(251, 569))
    assert sum((row[2] & 0xFFFFFFFF) == (INIT & 0xFFFFFFFF) for row in rows.values()) == 1
    assert sum((row[2] & 0xFFFFFFFF) == (ATTR & 0xFFFFFFFF) for row in rows.values()) == 55
    assert sum((row[2] & 0xFFFFFFFF) == (GROUP & 0xFFFFFFFF) for row in rows.values()) == 262
    GROUPS.clear()
    ATTRS.clear()
    words, decoded, receipt = boot.dt.vr.source(k, [INIT, ATTR, GROUP, CONSTRUCT, COMPACT])
    spans = ((ATTR, B + 0x872FF20), (INIT, B + 0x872FFA0),
             (GROUP, B + 0x872FFC4), (CONSTRUCT, B + 0x802B6A0),
             (COMPACT, B + 0x7FFDB40))
    words = {pc: word for pc, word in words.items()
             if any(start <= pc < end for start, end in spans)}
    decoded = {pc: decoded[pc] for pc in words}
    assert len(words) == 189
    cold, declarations, mutable = {}, [], []

    def declare(address, size, role, *, writable=False, pointer=False):
        raw, proof = section(k, address, size)
        data = bytearray(raw)
        relocation = None
        if pointer:
            assert size == 8
            encoded = struct.unpack_from("<Q", raw)[0]
            target = _pointer(encoded)
            struct.pack_into("<Q", data, 0, target)
            relocation = dict(field=address, raw=encoded, target=target,
                              auth=0, key=0, addrdiv=0, diversity=0)
        for offset, value in enumerate(data):
            field = address + offset
            assert field not in cold or cold[field] == value, hex(field)
            cold[field] = value
        declarations.append(dict(address=address, bytes=size, role=role,
                                 mutable=writable, raw=raw.hex(), data=data.hex(),
                                 source=proof, relocation=relocation))
        if writable:
            mutable.append((address, size))
        return bytes(data)

    # Do not admit unread pointer-containing descriptor words, its ticket
    # lock, or a cold replacement for the live startup phase. These are the
    # only descriptor fields consumed by the normal first-slab allocator.
    array = int.from_bytes(declare(TABLE, 8, "compact-ID first static array pointer",
                                   writable=True, pointer=True), "little")
    bitmap = int.from_bytes(declare(TABLE + 0x60, 8, "compact-ID first static bitmap pointer",
                                    writable=True, pointer=True), "little")
    declare(TABLE + 0xDC, 8, "compact-ID live count and first-free compiler storage", writable=True)
    array_data = declare(array, 1024 * 8, "compact-ID actual initial static pointer slab", writable=True)
    bitmap_data = declare(bitmap, 128, "compact-ID actual initially-free static bitmap", writable=True)
    assert array_data == bytes(8192) and bitmap_data == b"\xff" * 128
    for address, role in ((GROUP_DEFAULT, "lck_grp_attr_default.grp_attr_val"),
                          (ATTR_DEFAULT, "lck_attr_default.lck_attr_val"),
                          (OPTIONS, "LcksOpts; retain its live upstream tunable value")):
        declare(address, 4, role, writable=True)
    # This is the exact immutable SIMD-read window containing the C string,
    # including real surrounding bytes rather than synthesized padding.
    name_window = declare(COMPAT_NAME & ~15, 32, "Compatibility APIs actual string/vector-read window")
    assert name_window[COMPAT_NAME & 15:][:19] == b"Compatibility APIs\0"
    declare(B + 0x7FC6800, 48, "actual shared SIMD strlen lane/mask constants")

    specs = []
    for index, (subsystem, rank, function, argument) in sorted(rows.items()):
        assert subsystem == 3
        callback = function & 0xFFFFFFFF
        if callback == INIT & 0xFFFFFFFF:
            assert index == 251 and argument == 0
            declare(COMPAT_GROUP, 0x58, "lck_grp_compat_grp compiler storage", writable=True)
            GROUPS.append(dict(index=index, spec=0, variable=COMPAT_GROUP,
                               name="Compatibility APIs", flags=None,
                               default_flags_address=GROUP_DEFAULT, compatibility=True,
                               flags_source="lck_group_init derives effective flags from live LcksOpts",
                               callback=INIT))
            continue
        assert callback in (ATTR & 0xFFFFFFFF, GROUP & 0xFFFFFFFF)
        size = 16 if callback == ATTR & 0xFFFFFFFF else 80
        raw, proof = section(k, argument, size)
        data = bytearray(raw)
        encoded = struct.unpack_from("<Q", raw)[0]
        variable = _pointer(encoded)
        struct.pack_into("<Q", data, 0, variable)
        for offset, value in enumerate(data):
            field = argument + offset
            assert field not in cold or cold[field] == value, hex(field)
            cold[field] = value
        specs.append(dict(index=index, subsystem=subsystem, rank=rank,
                          callback=B + callback, argument=argument, bytes=size,
                          raw=raw.hex(), data=data.hex(), source=proof,
                          relocation=dict(field=argument, raw=encoded, target=variable,
                                          auth=0, key=0, addrdiv=0, diversity=0)))
        if callback == ATTR & 0xFFFFFFFF:
            set_flags, clear_flags = struct.unpack_from("<II", data, 8)
            declare(variable, 4, "lck_attr_startup_spec user attribute compiler storage", writable=True)
            ATTRS.append(dict(index=index, spec=argument, variable=variable,
                              set_flags=set_flags, clear_flags=clear_flags,
                              default_flags_address=ATTR_DEFAULT, callback=ATTR))
        else:
            assert 0 in data[8:72]
            name = bytes(data[8:72]).split(b"\0", 1)[0].decode()
            flags = struct.unpack_from("<I", data, 72)[0]
            declare(variable, 0x58, "lck_grp_spec user group compiler storage", writable=True)
            GROUPS.append(dict(index=index, spec=argument, variable=variable,
                               name=name, flags=flags, default_flags_address=GROUP_DEFAULT,
                               compatibility=False, callback=GROUP))

    MUTABLE_STORAGE = _ranges(mutable)
    assert all(address + offset in cold for address, size in MUTABLE_STORAGE for offset in range(size))
    save(out / "groups-source.json", dict(
        build="21G93", first=251, last=568,
        entries=dict(lck_group_init=INIT, lck_attr_startup_init=ATTR,
                     lck_grp_startup_init=GROUP, lck_grp_init_flags=CONSTRUCT,
                     compact_id_get_locked=COMPACT),
        public=["osfmk/kern/lock_group.c:80..85,118..160,191..228,414..421",
                "osfmk/kern/lock_group.h:184..210", "osfmk/kern/compact_id.c:140..180"],
        functions=receipt["functions"], bound_spans=spans,
        groups=GROUPS, attrs=ATTRS, specs=specs, declarations=declarations,
        declared_bytes=len(cold), mutable_storage=MUTABLE_STORAGE,
        mutable_overlap_policy="fill absent bytes only; all live values and typed origins take precedence",
        immutable_overlap_policy="existing bytes must equal the independently rebased KC declarations",
        static_allocator=dict(descriptor=TABLE, array=array, slots=1024,
                              bitmap=bitmap, bitmap_bytes=128,
                              count=TABLE + 0xDC, first_free=TABLE + 0xE0,
                              existing_allocator_and_group_RAM="retained from own upstream actor"),
        inherited_inputs=dict(phase=B + 0x7A92E04, normal_phase=3,
                              stack="live caller and nested helper backing",
                              guard="live upstream guard if used by shared string helpers",
                              strings="caller binds strlcpy/strlen/memcpy instruction implementations",
                              loop="caller binds startup dispatch loop"),
        normal_outputs=dict(new_groups=263, attributes=55,
                            group_flags="compiler spec flags OR live lck_grp_attr_default",
                            attr_flags="(live lck_attr_default OR set_flags) AND NOT clear_flags",
                            compatibility_tail="real store of NULL to static array[0] after group initialization",
                            compact_ids="chosen from each actor's live bitmap/count, never supplied by this binding"),
        strict_external_boundaries=dict(runtime_group_lock=B + 0x802B6A0,
                                        compact_id_growth=B + 0x7FFDB60,
                                        compact_id_panic=B + 0x7FFDB40),
        words=[[pc, value.hex(), *decoded[pc]] for pc, value in sorted(words.items())]))
    return words, decoded, cold
