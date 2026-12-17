#ifndef APFS_HASH_LOOKUP_H
#define APFS_HASH_LOOKUP_H
#include "../ane_ap_notify/mmu_runtime_service_table.h"

typedef struct {
    service_table_call pending;
    mapper_word value, stop, missing, width, reads, writes, actions;
    unsigned status, returned;
} apfs_hash_lookup_result;

/* 21G93 A74DF50. VNOP_FSYNC arguments supplied by vclean. Profile 7,
 * regular file with no queued cluster writeback, on an existing mount. */
int apfs_fsync_reference(const mapper_bus *,mapper_word args,mapper_word sp,
    mapper_word ret,unsigned profile,apfs_hash_lookup_result *);
/* 819FC04 in vclean after vm_object_destroy, with live X20/X22 and SP. */
int apfs_reclaim_reference(const mapper_bus *,mapper_word vnode,mapper_word context,
    mapper_word sp,unsigned profile,apfs_hash_lookup_result *);

/* Ordinary registration prefix at 21G93 A79BE74, software profile 7.
 * Input x8=id+volume_id, x19=fsnode, x20=attribute name, x21=volume,
 * x24=AE14000. Acquires the actual initialized bucket rwlock and performs
 * the bucket lookup. An existing node returns EEXIST. BED4 requests IOMallocTypeImpl with
 * declaration 7F6D970; its allocator dependencies execute on this same Bus.
 * Missing bytes/actions and unsupported paths stop strictly.
 * Private stack spills and PAC are covered by the function ABI. */
int apfs_hash_lookup_reference(const mapper_bus *, const mapper_word x[31],
    unsigned profile, apfs_hash_lookup_result *);
/* A79BE30 takes volume, candidate and name in X0-X2 and returns at LR.
 * A79C0D8 finishes registration of X0, also returning at LR.
 * A79BE7C takes the masked bucket in X8 and returns the gate in value at
 * A79BED8 when the typed view and its cache have supplied storage.
 * A79BED8 takes that 32-byte allocation in X0 and returns to A7098F4.
 * A7098F4 consumes the returned errno and X28, finishing at A709984. */
int apfs_hash_publish_reference(const mapper_bus *,mapper_word entry,
    const mapper_word x[31],unsigned profile,apfs_hash_lookup_result *);
/* Continue the live A79BE7C frame through insertion, output transfer and
 * source unlock. A70980C retains X24 for record cleanup. */
int apfs_register_vnode_reference(const mapper_bus *,mapper_word x[31],
    mapper_word *sp,apfs_hash_lookup_result *);
/* A709984, normal non-create branch through output ownership transfer.
 * value is the reloaded v_data at the interior stop A709528. */
int apfs_output_vnode_reference(const mapper_bus *,const mapper_word x[31],
    mapper_word sp,unsigned profile,apfs_hash_lookup_result *);
/* A709248 saves and acquires the source lock. A709528 consumes that
 * saved slot and selects inline data (A7095C0) or cleanup (A70980C). */
int apfs_source_inode_reference(const mapper_bus *,mapper_word entry,
    const mapper_word x[31],mapper_word sp,unsigned profile,apfs_hash_lookup_result *);
/* A708D90: X23 attribute name, X25 volume, X26 source ID. A miss
 * returns the saved empty-vnode pointer in value at A708DF4 or A708DB0.
 * A hit returns the referenced vnode in value at A708F4C. */
int apfs_outer_lookup_reference(const mapper_bus *,const mapper_word x[31],
    mapper_word sp,unsigned profile,apfs_hash_lookup_result *);
/* Ordinary APFS source lookup. A7425CC takes the caller SP (including
 * the empty vnode at [SP]); A742774 consumes the inode in X0.
 * A742774 and A742D58 take the active APFS frame SP.
 * A bucket miss returns the pending inode read. A null result with an
 * empty vnode enters vnode_put and stops at its internal locked call.
 * 81A1B24 also accepts the vnode directly in X0 after a lookup hit.
 * The published object replaces the same temporary list node after vnode
 * initialization. A742CBC takes the active lookup SP and unregisters that
 * temporary node, returning its ordinary unowned gate to the raw typed-free
 * boundary (pending X0=7F6D9B0, X1=gate, LR=A79C2D4).
 * A79C3A8 accepts the live VNOP_RECLAIM frame with X0=published node and
 * LR=A746698. The same A79C178 unlink path handles the published node.
 * Resume A79C2D4 with the unlink SP (lookup SP-0x50), X19=temporary node,
 * X21=bucket index and preserved X23. Its actual register-save slots restore
 * the lookup caller before the bucket unlock and A742CC4..A742E4C return. */
int apfs_source_lookup_reference(const mapper_bus *,mapper_word entry,
    const mapper_word x[31],mapper_word sp,unsigned profile,apfs_hash_lookup_result *);
#endif
