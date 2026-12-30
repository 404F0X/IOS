#include "apfs_nx_cache_state.h"
#include "apfs_nx_cache.h"

#include <string.h>

#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "The APFS state images require a little-endian host"
#endif

_Static_assert(sizeof(apfs_nx_cache_queue) == 16, "queue ABI");
_Static_assert(sizeof(apfs_nx_cache_state) == 0x510, "cache ABI");
_Static_assert(sizeof(apfs_nx_cache_manager_state) == 0x1b0, "manager ABI");
#define CHECK_OFFSET(type, field, offset) \
    _Static_assert(offsetof(type, field) == offset, "offset: " #field)
CHECK_OFFSET(apfs_nx_cache_state, field_188, 0x188);
CHECK_OFFSET(apfs_nx_cache_state, field_190, 0x190);
CHECK_OFFSET(apfs_nx_cache_state, block_size, 0x298);
CHECK_OFFSET(apfs_nx_cache_state, object_capacity, 0x2a0);
CHECK_OFFSET(apfs_nx_cache_state, bucket_count, 0x2b0);
CHECK_OFFSET(apfs_nx_cache_state, buckets_address, 0x2b8);
CHECK_OFFSET(apfs_nx_cache_state, queues, 0x2d8);
CHECK_OFFSET(apfs_nx_cache_state, auxiliary_address, 0x360);
CHECK_OFFSET(apfs_nx_cache_state, byte_capacity, 0x3a8);
CHECK_OFFSET(apfs_nx_cache_state, time_seconds, 0x4f0);
CHECK_OFFSET(apfs_nx_cache_manager_state, max_mem, 0x28);
CHECK_OFFSET(apfs_nx_cache_manager_state, time_seconds, 0x1a0);
#undef CHECK_OFFSET

apfs_nx_cache_state_status apfs_nx_cache_state_measure(uint64_t max_mem,
    uint32_t block_size, apfs_nx_cache_state_requirements *requirements)
{
    if (!requirements || !max_mem || block_size != 4096)
        return APFS_NX_CACHE_STATE_INVALID;
    if (max_mem > APFS_NX_CACHE_STATE_MAX_MEMORY)
        return APFS_NX_CACHE_STATE_RANGE;

    const uint32_t initial = apfs_nx_initial_cache_limit(max_mem, block_size);
    const apfs_nx_cache_plan plan = apfs_nx_plan_cache(initial, block_size, 0);
    if (!plan.buckets || plan.buckets > APFS_NX_CACHE_STATE_MAX_BUCKETS)
        return APFS_NX_CACHE_STATE_RANGE;
    *requirements = (apfs_nx_cache_state_requirements){
        .initial_objects = initial,
        .objects = plan.objects,
        .buckets = plan.buckets,
        .auxiliary_entries = APFS_NX_CACHE_STATE_AUX_ENTRIES,
        .byte_capacity = (uint64_t)plan.objects * block_size,
        .manager_budget = apfs_nx_manager_budget(max_mem)
    };
    return APFS_NX_CACHE_STATE_OK;
}

static int valid_range(uint64_t address, uint64_t length)
{
    return address && !(address & 7) && address <= UINT64_MAX - length;
}

static int overlap(uint64_t a, uint64_t an, uint64_t b, uint64_t bn)
{
    return a < b + bn && b < a + an;
}

apfs_nx_cache_state_status apfs_nx_cache_state_init(
    const apfs_nx_cache_state_config *config,
    apfs_nx_cache_state *cache, apfs_nx_cache_manager_state *manager,
    uint64_t *buckets, size_t bucket_capacity,
    uint64_t *auxiliary, size_t auxiliary_capacity)
{
    if (!config || !cache || !manager || !buckets || !auxiliary)
        return APFS_NX_CACHE_STATE_INVALID;

    apfs_nx_cache_state_requirements r;
    apfs_nx_cache_state_status status = apfs_nx_cache_state_measure(
        config->max_mem, config->block_size, &r);
    if (status != APFS_NX_CACHE_STATE_OK)
        return status;

    const uint64_t bucket_bytes = (uint64_t)r.buckets * sizeof(*buckets);
    const uint64_t aux_bytes = (uint64_t)r.auxiliary_entries * sizeof(*auxiliary);
    if (!valid_range(config->cache_address, sizeof(*cache)) ||
        !valid_range(config->buckets_address, bucket_bytes) ||
        !valid_range(config->auxiliary_address, aux_bytes))
        return APFS_NX_CACHE_STATE_RANGE;
    if (overlap(config->cache_address, sizeof(*cache),
            config->buckets_address, bucket_bytes) ||
        overlap(config->cache_address, sizeof(*cache),
            config->auxiliary_address, aux_bytes) ||
        overlap(config->buckets_address, bucket_bytes,
            config->auxiliary_address, aux_bytes))
        return APFS_NX_CACHE_STATE_RANGE;
    if (bucket_capacity < r.buckets || auxiliary_capacity < r.auxiliary_entries)
        return APFS_NX_CACHE_STATE_CAPACITY;

    memset(cache, 0, sizeof(*cache));
    memset(manager, 0, sizeof(*manager));
    memset(buckets, 0, (size_t)bucket_bytes);
    memset(auxiliary, 0, (size_t)aux_bytes);
    cache->field_188 = 1024;
    cache->field_190 = 1024;
    cache->block_size = config->block_size;
    cache->batch_objects = 128;
    cache->object_capacity = r.objects;
    cache->bucket_count = r.buckets;
    cache->bucket_mask = r.buckets - 1;
    cache->buckets_address = config->buckets_address;
    for (size_t i = 0; i < 8; ++i)
        cache->queues[i].last_slot_address = config->cache_address +
            offsetof(apfs_nx_cache_state, queues) + i * sizeof(cache->queues[0]);
    cache->auxiliary_address = config->auxiliary_address;
    cache->byte_capacity = r.byte_capacity;
    cache->batch_bytes = (uint64_t)config->block_size * cache->batch_objects;
    cache->byte_target = r.byte_capacity;
    cache->time_seconds = config->cache_time_seconds;
    manager->max_mem = config->max_mem;
    manager->budget = r.manager_budget;
    manager->time_seconds = config->manager_time_seconds;
    return APFS_NX_CACHE_STATE_OK;
}
