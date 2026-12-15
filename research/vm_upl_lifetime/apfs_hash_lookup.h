#ifndef APFS_HASH_LOOKUP_H
#define APFS_HASH_LOOKUP_H
#include "../ane_ap_notify/mmu_runtime_service_table.h"

typedef struct {
    service_table_call pending;
    mapper_word value, stop, missing, width, reads, writes, actions;
    unsigned status, returned;
} apfs_hash_lookup_result;

/* Ordinary registration prefix at 21G93 A79BE74, software profile 7.
 * Input x8=id+volume_id, x19=fsnode, x20=attribute name, x21=volume,
 * x24=AE14000. Acquires the actual initialized bucket rwlock and performs
 * the real empty hash-bucket lookup. BED4 requests IOMallocTypeImpl with
 * declaration 7F6D970; its allocator dependencies execute on this same Bus.
 * Missing bytes/actions and nonempty/unsupported paths stop strictly.
 * Private stack spills and PAC are covered by the function ABI. */
int apfs_hash_lookup_reference(const mapper_bus *, const mapper_word x[31],
    unsigned profile, apfs_hash_lookup_result *);
/* A79BE7C takes the masked bucket in X8 and returns the gate in value at
 * A79BED8 when the typed view and its cache have supplied storage.
 * A79BED8 takes that 32-byte allocation in X0 and returns to A7098F4.
 * A7098F4 consumes the returned errno and X28, finishing at A709984. */
int apfs_hash_publish_reference(const mapper_bus *,mapper_word entry,
    const mapper_word x[31],unsigned profile,apfs_hash_lookup_result *);
/* A709984, normal non-create branch through output ownership transfer.
 * value is the reloaded v_data at the interior stop A709528. */
int apfs_output_vnode_reference(const mapper_bus *,const mapper_word x[31],
    mapper_word sp,unsigned profile,apfs_hash_lookup_result *);
/* A709248 saves and acquires the source lock. A709528 consumes that
 * saved slot and selects inline data (A7095C0) or cleanup (A70980C). */
int apfs_source_inode_reference(const mapper_bus *,mapper_word entry,
    const mapper_word x[31],mapper_word sp,unsigned profile,apfs_hash_lookup_result *);
/* A708D90: X23 attribute name, X25 volume, X26 source ID. A miss
 * returns the saved empty-vnode pointer in value at A708DF4 or A708DB0. */
int apfs_outer_lookup_reference(const mapper_bus *,const mapper_word x[31],
    mapper_word sp,unsigned profile,apfs_hash_lookup_result *);
#endif
