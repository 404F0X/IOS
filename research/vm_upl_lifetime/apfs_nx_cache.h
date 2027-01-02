#ifndef APFS_NX_CACHE_H
#define APFS_NX_CACHE_H

#include <stdint.h>

/* A7EB6F4, ordinary single-device mount. The boot option has not yet
 * been queried. Return the low 32-bit object count consumed by the caller. */
uint32_t apfs_nx_initial_cache_limit(uint64_t memory_bytes, uint32_t block_size);

typedef struct {
    uint32_t objects;
    uint32_t buckets;
} apfs_nx_cache_plan;

/* A7EB858, after selecting the boot option or the initial count.
 * mount_flags is the W20 value read from the caller's SP+0xb8. */
apfs_nx_cache_plan apfs_nx_plan_cache(uint32_t requested, uint32_t block_size,
    uint32_t mount_flags);

/* A7F00D8, the byte budget of obj_mem_mgr, independent of object counts. */
uint64_t apfs_nx_manager_budget(uint64_t memory_bytes);

#endif
