#ifndef APFS_HASH_SETUP_H
#define APFS_HASH_SETUP_H
#include "ubc_setsize.h"

typedef ubc_setsize_result apfs_hash_setup_result;

/* 21G93 normal fsnode hash initialization. Profile 7 omits private call
 * frames; SP still addresses the caller's explicit sysctl scratch storage.
 * Entries: A715F7C prefix; A78362C raw hash storage (SP is callee SP);
 * A715FE4 successful sysctl continuation; A716054 raw lock-vector storage;
 * A71608C initialized lock in X0. Actual allocation runs through kalloc_ext.
 * The allocation prefix reports requested bytes in value. Each lock
 * request stops pending at A716088. Completion stops at A7160A4
 * with status=0 and returned=0 because the enclosing function continues. */
int apfs_hash_setup_reference(const mapper_bus *, mapper_word entry,
    const mapper_word x[31], mapper_word sp, unsigned profile,
    apfs_hash_setup_result *);
#endif
