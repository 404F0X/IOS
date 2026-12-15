#ifndef APFS_RELEASE_H
#define APFS_RELEASE_H
#include "context_free.h"

typedef struct {
    service_table_call pending;
    mapper_word value, stop, missing, width, reads, writes, actions;
    unsigned status, returned;
} apfs_release_result;

/* 21G93 ordinary file creation, software profile 7. A70980C releases the
 * scratch pointer at SP+78, A709834 releases the type-4 record in X27.
 * A79E73C releases the query key (x27, size x24, name length x23),
 * preserving x0 and selecting publication or the error epilogue.
 * Also accepts the actual function entries A79DAB8, 85ECED0, 85ED510,
 * 85ED578 and 80271B4 with native X0..X2 and X30 return address.
 * A79DAB8 type 3 destroys a non-symlink fsnode's empty xfields, its
 * three rwlocks and mutex when bit 44 at +98 is set, and clears that bit.
 * It reads APFS lock groups at AE14CF0/AE14CE8 and the mutex poison
 * constant at 700DA08 (8 bytes); each permanent group needs +4 flags,
 * +10 mutex count and +14 rwlock count. With a null +B0 auxiliary object,
 * stops pending at A79DC44 -> 808D358, X0=[AE14D20], X1=fsnode,
 * return A79DC48. Nonempty xfields, symlinks, dynamic groups and lock
 * diagnostics remain strict boundaries, preserving prior writes.
 * 85ECED0 releases a typed temporary gate (X0=release view, X1=gate),
 * including the zone/stats/metadata checks and small-zone magazine free.
 * The release view 7F6D9B0 may share zone 203 and stats with allocation
 * view 7F6D970. The caller has already destroyed the gate and released
 * its owning thread. Return at A79C2D4 precedes the caller's byte counter
 * decrement; this function neither repeats that prefix nor runs the caller.
 * 7FC0C00 with LR=84AF0E0 continues ubc_info_free through both zone
 * returns to vm_object_deallocate. Requires the live FP, saved X19 and
 * saved return addresses in the UBC and vnode pager frames.
 * 80E7ED8 releases a reaped VM object in X19 with its saved LR in X30.
 * Private software frames/PAC are excluded; persistent accesses retain
 * their exact PCs. Missing slab/heap/CPU state stops strictly, preserving
 * every preceding accounting write and zero. DC ZVA has no implicit CPU.
 * Interior entries finish at A709840; returned means that boundary was
 * reached, rather than execution of the enclosing function's epilogue. */
int apfs_release_reference(const mapper_bus *, mapper_word entry,
    const mapper_word x[31], mapper_word sp, unsigned profile,
    const upl_context_free_cpu *, apfs_release_result *);
#endif
