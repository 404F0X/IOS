#include "apfs_nx_first.h"

#include <string.h>

#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "APFS images require a little-endian host"
#endif

#define OFFSET(type, field, value) \
    _Static_assert(offsetof(type, field) == value, "offset: " #field)
_Static_assert(sizeof(apfs_nx_first_object) == 0x4a8, "nx_t ABI");
_Static_assert(sizeof(apfs_nx_first_keybag) == 0x48, "keybag ABI");
_Static_assert(sizeof(apfs_nx_first_gc_entry) == 16, "registration ABI");
OFFSET(apfs_nx_first_object, flags, 0x10);
OFFSET(apfs_nx_first_object, type, 0x24);
OFFSET(apfs_nx_first_object, data_address, 0x38);
OFFSET(apfs_nx_first_object, hash_next, 0x48);
OFFSET(apfs_nx_first_object, queue_next, 0x58);
OFFSET(apfs_nx_first_object, oid, 0x70);
OFFSET(apfs_nx_first_object, nxsb_address, 0xc0);
OFFSET(apfs_nx_first_object, initialized, 0x132);
OFFSET(apfs_nx_first_object, sector_size, 0x140);
OFFSET(apfs_nx_first_object, keybag_address, 0x1c0);
OFFSET(apfs_nx_first_object, queue_1d8, 0x1d8);
OFFSET(apfs_nx_first_object, queue_208, 0x208);
OFFSET(apfs_nx_first_object, field_408, 0x408);
#undef OFFSET

static void store32(uint8_t *p, uint32_t n) { memcpy(p, &n, sizeof(n)); }
static void store64(uint8_t *p, uint64_t n) { memcpy(p, &n, sizeof(n)); }
static uint64_t load64(const uint8_t *p)
{
    uint64_t n;
    memcpy(&n, p, sizeof(n));
    return n;
}

static int address(uint64_t p, size_t bytes)
{
    return p && !(p & 7) && p <= UINT64_MAX - bytes;
}

static int valid_object(const apfs_nx_first_config *c,
    const apfs_nx_first_object *o)
{
    return c && o && address(c->cache_address, sizeof(apfs_nx_cache_state)) &&
        address(c->object_address, sizeof(*o)) &&
        address(c->data_address, APFS_NX_FIRST_BLOCK_SIZE) &&
        o->cache_address == c->cache_address &&
        o->data_address == c->data_address && o->type == 0x80000001u &&
        o->object_bytes == sizeof(*o) && o->data_bytes == APFS_NX_FIRST_BLOCK_SIZE &&
        o->oid == 1 && o->xid == 1;
}

apfs_nx_first_status apfs_nx_first_initialize(const apfs_nx_first_config *c,
    apfs_nx_first_object *o, uint8_t block[APFS_NX_FIRST_BLOCK_SIZE],
    apfs_nx_first_keybag *keybag)
{
    if (!block || !keybag || !valid_object(c, o) || !c->block_count ||
        !address(c->device_address, 16) ||
        !address(c->keybag_address, sizeof(*keybag)) ||
        !c->keybag_callback_address || c->sector_size != 512)
        return APFS_NX_FIRST_INVALID;
    if (o->nxsb_address || o->keybag_address || o->initialized)
        return APFS_NX_FIRST_STATE;

    memset(block + 0x20, 0, APFS_NX_FIRST_BLOCK_SIZE - 0x20);
    store32(block + 0x20, UINT32_C(0x4253584e)); /* NXSB */
    store32(block + 0x24, APFS_NX_FIRST_BLOCK_SIZE);
    store64(block + 0x28, c->block_count);
    store64(block + 0x40, 2); /* NX_INCOMPAT_VERSION2 */
    store64(block + 0x58, 1024);
    store64(block + 0x60, 1);

    o->nxsb_address = c->data_address;
    o->device_address = c->device_address;
    o->nx_cache_address = c->cache_address;
    o->initialized = 1;
    o->sector_size = c->sector_size;
    o->sectors_per_block = APFS_NX_FIRST_BLOCK_SIZE / c->sector_size;
    o->field_148 = 1;
    o->field_14c = 0;
    o->keybag_address = c->keybag_address;
    o->queue_1d8 = (apfs_nx_cache_queue){0, c->object_address + 0x1d8};
    o->queue_208 = (apfs_nx_cache_queue){0, c->object_address + 0x208};
    o->field_408 = UINT64_MAX;
    memset(keybag, 0, sizeof(*keybag));
    keybag->callback_address = c->keybag_callback_address;
    keybag->object_address = c->object_address;
    return APFS_NX_FIRST_OK;
}

apfs_nx_first_status apfs_nx_first_publish(const apfs_nx_first_config *c,
    apfs_nx_first_object *o, apfs_nx_cache_state *cache,
    uint64_t *buckets, size_t capacity, uint64_t *published)
{
    if (!valid_object(c, o) || !cache || !buckets || !published)
        return APFS_NX_FIRST_INVALID;
    if (!cache->bucket_count || cache->bucket_count > APFS_NX_CACHE_STATE_MAX_BUCKETS ||
        (cache->bucket_count & (cache->bucket_count - 1)) ||
        cache->bucket_mask != cache->bucket_count - 1 ||
        !address(cache->buckets_address, (size_t)cache->bucket_count * 8))
        return APFS_NX_FIRST_STATE;
    if (capacity < cache->bucket_count)
        return APFS_NX_FIRST_CAPACITY;
    const size_t bucket = (size_t)(o->oid & cache->bucket_mask);
    const uint64_t queue_slot = c->cache_address +
        offsetof(apfs_nx_cache_state, queues);
    if (!o->initialized || o->nxsb_address != c->data_address ||
        o->flags != UINT64_C(0x80000042) || *published || buckets[bucket] ||
        cache->queues[0].first || cache->queues[0].last_slot_address != queue_slot)
        return APFS_NX_FIRST_STATE;

    o->hash_next = 0;
    o->hash_previous_slot = cache->buckets_address + bucket * 8;
    buckets[bucket] = c->object_address;
    o->queue_next = 0;
    o->queue_previous_slot = queue_slot;
    cache->queues[0].first = c->object_address;
    cache->queues[0].last_slot_address = c->object_address +
        offsetof(apfs_nx_first_object, queue_next);
    o->flags = (o->flags & ~UINT64_C(2)) | 1;
    *published = c->object_address;
    return APFS_NX_FIRST_OK;
}

apfs_nx_first_status apfs_nx_first_gc_register(
    apfs_nx_first_gc_entry table[APFS_NX_FIRST_GC_SLOTS],
    uint64_t callback, uint64_t object)
{
    if (!table || !callback || !object)
        return APFS_NX_FIRST_INVALID;
    for (size_t i = 0; i < APFS_NX_FIRST_GC_SLOTS; ++i) {
        if (!table[i].callback_address) {
            table[i] = (apfs_nx_first_gc_entry){callback, object};
            return APFS_NX_FIRST_OK;
        }
    }
    return APFS_NX_FIRST_GC_FULL;
}

apfs_nx_first_status apfs_nx_first_select_media(
    const apfs_nx_first_config *c, const apfs_nx_first_object *o,
    apfs_nx_cache_state *cache, uint8_t block[APFS_NX_FIRST_BLOCK_SIZE],
    const uint8_t *media, size_t bytes)
{
    if (!valid_object(c, o) || !cache || !block || !media)
        return APFS_NX_FIRST_INVALID;
    if (bytes != APFS_NX_FIRST_BLOCK_SIZE)
        return APFS_NX_FIRST_CAPACITY;
    if (o->nxsb_address != c->data_address || !o->initialized ||
        cache->block_size != APFS_NX_FIRST_BLOCK_SIZE)
        return APFS_NX_FIRST_STATE;
    memmove(block, media, APFS_NX_FIRST_BLOCK_SIZE);
    store64((uint8_t *)cache + 0x180, c->object_address);
    cache->field_188 = load64(block + 0x58);
    return APFS_NX_FIRST_OK;
}
