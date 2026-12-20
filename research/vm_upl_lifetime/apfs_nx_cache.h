#ifndef APFS_NX_CACHE_H
#define APFS_NX_CACHE_H

#include <stdint.h>

/* A7EB6F4, ordinary single-device mount. The boot option has not yet
 * been queried. Return the low 32-bit object count consumed by the caller. */
uint32_t apfs_nx_initial_cache_limit(uint64_t memory_bytes, uint32_t block_size);

#endif
