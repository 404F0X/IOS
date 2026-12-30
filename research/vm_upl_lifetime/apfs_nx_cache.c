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

apfs_nx_cache_plan apfs_nx_plan_cache(uint32_t requested, uint32_t block_size,
    uint32_t mount_flags)
{
    uint32_t count = requested;
    if (!(mount_flags & 1) && count > 5032) {
        if (block_size <= 4096)
            count = 10064;
        else if (block_size <= 8192)
            count = 5032;
        else
            count = 5032 / (block_size >> 13);
    }
    uint32_t buckets = 512;
    while (buckets < (count >> 2))
        buckets <<= 1;
    return (apfs_nx_cache_plan){.objects=count, .buckets=buckets};
}

uint64_t apfs_nx_manager_budget(uint64_t memory_bytes)
{
    const uint64_t limit = UINT64_C(10) << 30;
    const uint64_t share = memory_bytes / 50;
    return share < limit ? share : limit;
}
