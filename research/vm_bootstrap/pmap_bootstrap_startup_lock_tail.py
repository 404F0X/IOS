"""Bind the last four ordinary LOCKS records without replacing live groups."""
from __future__ import annotations

import struct

from pmap_bootstrap_cpu_selection_check import B, boot, save, section

SINGLE, ARRAYS, MASTER = (B + n for n in (0x873169C, 0x87334AC, 0x805098C))
MUTEX, WORKER = B + 0xAB9A748, B + 0xAB48100
CACHE_BASE = B + 0x7004000
# Only writable cold declarations which this binding actually admits.
# Group fields and the master processor object are deliberately absent.
MUTABLE_STORAGE = (
    (MUTEX, 16),
    (B + 0xABE4858, 0x4000),
    (B + 0xABE8858, 0x800),
    (WORKER + 8, 0x21),
    (WORKER + 0x38, 8),
    (WORKER + 0x50, 0x18),
    (WORKER + 0x70, 0x10),
)
INHERITED_GROUPS = (
    (B + 0xAB4078C, 4, "workload_config_lck_grp refcount; conditional allocated-group retain"),
    (B + 0xAB40790, 4, "workload_config_lck_grp live attribute/compact ID"),
    (B + 0xAB4079C, 4, "workload_config_lck_grp live mutex count"),
    (B + 0xAB40944, 4, "ht_lck_grp refcount; conditional allocated-group retain"),
    (B + 0xAB40948, 4, "ht_lck_grp live attribute/compact ID"),
    (B + 0xAB4094C, 4, "ht_lck_grp live spin count"),
)


def bind(k, out, rows):
    """Return (words, decoded, cold); expose only cold ranges as MUTABLE_STORAGE.

    Fill missing mutable bytes, keeping existing values and typed origins.
    Immutable descriptor fields must match their relocated compiler bytes.
    Rows and all lock-group values are the actual upstream runtime outputs.
    """
    assert set(rows) == {807, 808, 809, 810}
    expected = {807: (SINGLE, 0), 808: (ARRAYS, B + 0xAB2E2A8),
                809: (ARRAYS, B + 0xAB2E2B8), 810: (MASTER, B + 0xAB4C028)}
    for index, (sub, rank, func, argument) in rows.items():
        target, arg = expected[index]
        assert sub == 3 and func & 0xFFFFFFFF == target - B and argument == arg
        assert rank == (0x7FFFFFFF if index == 807 else 0xFFFFFFFF)
    out.mkdir(parents=True, exist_ok=True)
    words, decoded, source = boot.dt.vr.source(k, [SINGLE, ARRAYS, MASTER])
    assert len(words) == 26 + 42 + 79
    cold, declarations, descriptors = {}, [], []
    for index, count, array in ((808, 512, B + 0xABE4858), (809, 64, B + 0xABE8858)):
        argument = rows[index][3]
        raw, proof = section(k, argument, 16)
        actual_count, pointer = struct.unpack_from("<IQ", raw[:4] + raw[8:])
        assert actual_count == count
        assert pointer and not pointer >> 63 and not (pointer >> 30) & 3
        assert not (pointer >> 32) & 0x7FFFF
        target = CACHE_BASE + (pointer & 0x3FFFFFFF)
        assert target == array
        # The target reads only ht_size and ht_bucket, not alignment padding.
        cold.update(enumerate(raw[:4], argument))
        cold.update(enumerate(struct.pack("<Q", target), argument + 8))
        descriptors.append(dict(record=index, address=argument, raw=raw.hex(), source=proof,
                                count=count, bucket=target, stride=32,
                                relocation=dict(field=argument + 8, raw=hex(pointer),
                                                target=target, auth=0),
                                admitted_fields=[[argument, 4], [argument + 8, 8]]))
    for address, size in MUTABLE_STORAGE:
        data, proof = section(k, address, size)
        assert data == bytes(size)
        cold.update(enumerate(data, address))
        declarations.append(dict(address=address, bytes=size, data=data.hex(), source=proof,
                                 role="own mutable compiler storage; fill missing backing only"))
    save(out / "lock-tail-source.json", dict(
        build="21G93", rows={str(index): list(row) for index, row in rows.items()},
        public=["osfmk/kern/workload_config.c:79..95", "osfmk/kern/lock_mtx.c:271..285",
                "osfmk/kern/epoch_sync.c:62..96", "osfmk/arm/locks_arm.c:367..382",
                "osfmk/kern/lock_group.c:270..279", "osfmk/kern/smr.c:2022..2046"],
        functions=source["functions"], descriptors=descriptors, declarations=declarations,
        declared_bytes=len(cold), mutable_storage=MUTABLE_STORAGE,
        mutable_overlap_policy="fill absent bytes only; preserve live values and typed origins",
        immutable_overlap_policy="descriptor fields must agree with their relocated KC declaration",
        inherited_groups=INHERITED_GROUPS, group_storage_admitted_as_cold=False,
        inherited_guard=B + 0xAB4D000, master_processor=B + 0xAB4C028,
        atomic_interface="startup_lock_add(Context *h, U pc, U address, unsigned dest, U value); actual 32-bit LDADD",
        expected=dict(single=dict(mutex=MUTEX, type_word=0x22000000,
                                  group_id="copy actual u32 K+AB40790", mutex_count_increment=1,
                                  NZCV="unchanged for a static group"),
                      arrays=dict(counts=[512, 64], spin_count_increment=576,
                                  bucket="+0/+8=self, +0x10=0, +0x18=0x11", NZCV=6),
                      master=dict(worker=WORKER, processor_field=WORKER + 8,
                                  processor=B + 0xAB4C028, waitq_flags=9, waitq_ticket_word=0x144,
                                  detach_reason=1, sect_queue_tails=WORKER + 0x48,
                                  barrier_tail=WORKER + 0x70, NZCV=6)),
        boundaries=dict(reference_failure=B + 0x8738138, nonmaster=B + 0x8050A14,
                        canary_failure=B + 0x8050AC4),
        words=[[pc, raw.hex(), *decoded[pc]] for pc, raw in sorted(words.items())]))
    return words, decoded, cold
