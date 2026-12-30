#include "apfs_nx_recycle.h"

#include <limits.h>
#include <stddef.h>
#include <string.h>

#define B_HDRALLOC UINT32_C(0x04000000)
#define B_META UINT32_C(0x00000100)
#define B_ZALLOC UINT32_C(0x08000000)
#define B_ASYNC UINT32_C(0x00000002)
#define B_CALL UINT32_C(0x00800000)
#define B_PASSIVE UINT32_C(0x00000800)

static uint64_t get(const uint8_t *p, unsigned n)
{
    uint64_t v = 0;
    unsigned i;
    for (i = 0; i < n; ++i) v |= (uint64_t)p[i] << (i * 8);
    return v;
}

static void put(uint8_t *p, uint64_t v, unsigned n)
{
    unsigned i;
    for (i = 0; i < n; ++i) p[i] = (uint8_t)(v >> (i * 8));
}

int apfs_nx_recycle_reference(const struct apfs_nx_recycle_input *in,
    const uint8_t old[APFS_NX_RECYCLE_HEADER_SIZE],
    const uint8_t page[APFS_NX_RECYCLE_PAGE_SIZE],
    struct apfs_nx_recycle_output *out)
{
    struct apfs_nx_recycle_output r;
    uint64_t slot, bucket;
    uint32_t flags;
    uint8_t *h = r.header;
    if (!in || !old || !page || !out) return 22;
    if (!in->buffer_address || !in->empty_address || !in->invalid_address ||
        !in->hash_table_address || !in->vnode_address ||
        !in->backing_address || !in->callback_address ||
        !in->callback_context ||
        in->buffer_address > UINT64_MAX - APFS_NX_RECYCLE_HEADER_SIZE ||
        in->vnode_address > UINT64_MAX - 0x88 ||
        in->backing_address > UINT64_MAX - APFS_NX_RECYCLE_PAGE_SIZE ||
        in->hash_mask > UINT64_MAX / 8 ||
        (in->hash_mask & (in->hash_mask + 1)) ||
        in->allocated_bytes > UINT64_MAX - APFS_NX_RECYCLE_PAGE_SIZE ||
        in->misses == UINT64_MAX || in->busy_count == UINT32_MAX) return 22;
    slot = ((in->vnode_address >> 8) + in->logical_block) & in->hash_mask;
    if (in->hash_table_address > UINT64_MAX - slot * 8) return 22;
    bucket = in->hash_table_address + slot * 8;
    if (!in->available_pages) return 12;

    /* getnewbuf -> bcleanbuf(FALSE), unique-head ordinary path. Its old
     * vnode and backing were already detached by the preceding release. */
    if (in->empty_first != in->buffer_address ||
        in->empty_last != in->buffer_address + 0x20 ||
        in->invalid_first != in->buffer_address ||
        in->bucket_first || in->vnode_clean_first || !in->mutex_owner ||
        get(old, 8) || get(old + 8, 8) != in->invalid_address ||
        get(old + 0x10, 8) != UINT64_C(0x87654321) ||
        get(old + 0x20, 8) || get(old + 0x28, 8) != in->empty_address ||
        get(old + 0x48, 4) != 3 || get(old + 0x50, 4) ||
        get(old + 0x58, 4) || get(old + 0x68, 8) ||
        get(old + 0x88, 8) || get(old + 0x90, 8) ||
        get(old + 0x98, 8) ||
        (get(old + 0x4c, 4) & UINT32_C(0x00000118))) return 45;
    if (in->vnode_type != 3 && in->vnode_type != 4) return 45;

    memset(&r, 0, sizeof(r));
    memcpy(h, old, APFS_NX_RECYCLE_HEADER_SIZE);
    flags = (uint32_t)get(old + 0x4c, 4) & B_HDRALLOC;
    /* bremfree_locked and bcleanbuf: preserve fields they do not touch,
     * including the stale tqe_prev and driver/transaction bookkeeping. */
    put(h + 0x20, 0, 8);
    put(h + 0x30, 0, 4);
    put(h + 0x48, UINT32_MAX, 4);
    put(h + 0x50, 1, 4);
    memset(h + 0x54, 0, 16);
    memset(h + 0x68, 0, 32);
    put(h + 0xa0, 0, 8);
    put(h + 0xc8, 0, 8);
    memset(h + 0xd8, 0, 16);
    put(h + 0xe8, 0, 4);
    memset(h + 0xf8, 0, 32);
    put(h + 0x118, 0, 4);

    /* buf_getblk -> binshash -> bgetvp_locked. Both destination lists are
     * empty, and the selected BQ_EMPTY header has no surviving owner. */
    put(h, 0, 8);
    put(h + 8, bucket, 8);
    put(h + 0x10, 0, 8);
    put(h + 0x18, in->vnode_address + 0x80, 8);
    put(h + 0x64, in->device_number, 4);
    put(h + 0x70, in->logical_block, 8);
    put(h + 0x78, in->logical_block, 8);
    put(h + 0x88, in->vnode_address, 8);

    /* allocbuf obtains a raw 4 KiB page; APFS fills every byte, registers
     * the asynchronous completion callback and sets B_PASSIVE. */
    put(h + 0x58, APFS_NX_RECYCLE_PAGE_SIZE, 4);
    put(h + 0x5c, APFS_NX_RECYCLE_PAGE_SIZE, 4);
    put(h + 0x68, in->backing_address, 8);
    put(h + 0x80, in->callback_address, 8);
    put(h + 0xd0, in->callback_context, 8);
    flags |= B_META | B_ZALLOC | B_ASYNC | B_CALL | B_PASSIVE;
    put(h + 0x4c, flags, 4);
    memcpy(r.data, page, APFS_NX_RECYCLE_PAGE_SIZE);

    r.buffer_address = in->buffer_address;
    r.empty_last = in->empty_address;
    r.bucket_address = bucket;
    r.bucket_first = r.vnode_clean_first = in->buffer_address;
    r.allocated_bytes = in->allocated_bytes + APFS_NX_RECYCLE_PAGE_SIZE;
    r.freed_bytes = in->freed_bytes;
    r.misses = in->misses + 1;
    r.incore_count = in->incore_count;
    r.busy_count = in->busy_count + 1;
    r.available_pages = in->available_pages - 1;
    *out = r;
    return 0;
}
