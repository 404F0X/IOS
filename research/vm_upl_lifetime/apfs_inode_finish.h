#ifndef APFS_INODE_FINISH_H
#define APFS_INODE_FINISH_H
#include "apfs_hash_lookup.h"

/* 21G93 A79D804..A79DAAC: finish the ordinary inode read. Same ABI and
 * result as apfs_source_lookup_reference. SP is the active A79D774 frame
 * (the caller SP minus 0xb0); X registers are those at entry. The saved
 * frame supplies the return PC, normally A742774.
 *
 * Handles VREG initialization, initialized xattr-presence cache, ordinary
 * selector-2 volumes with no secondary records, and an absent inode with
 * query status 0 or 2. Unresolved xattr reads, record lists, logging and
 * other inode types stop strictly at their native call/branch boundary.
 * 802D334 exposes the same rwinit with lock, group and attribute in X0..2.
 * A79DA2C is also accepted to consume an actual xattr-query result in X0;
 * X19-X22 and SP must be the live values at that continuation. A miss
 * completes directly; an allocated xattr record stops at its release.
 */
int apfs_inode_finish_reference(const mapper_bus *,mapper_word entry,
    const mapper_word x[31],mapper_word sp,unsigned profile,
    apfs_hash_lookup_result *);
#endif
