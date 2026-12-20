#include "apfs_nx_cache.h"

uint32_t apfs_nx_initial_cache_limit(uint64_t memory_bytes, uint32_t block_size)
{
    if (memory_bytes < (UINT64_C(3) << 28))
        return 2500;

    /* UMULH followed by LSR #5 implements division by 57. UDIV gives 0
     * for a zero divisor. The minimum and alignment use W26. */
    const uint64_t bytes = memory_bytes / 57;
    const uint32_t count = block_size ? (uint32_t)(bytes / block_size) : 0;
    if (count < 4096)
        return 4096;
    return (count + 1023u) & ~UINT32_C(1023);
}
