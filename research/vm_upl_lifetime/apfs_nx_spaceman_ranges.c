#include "apfs_nx_spaceman_ranges.h"

static uint32_t le32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 |
        (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static uint64_t le64(const uint8_t *p)
{
    return le32(p) | (uint64_t)le32(p + 4) << 32;
}

enum apfs_range_result apfs_nx_spaceman_ranges_apply(
    const uint8_t sm[4096], uint64_t blocks, const apfs_nx_range_leaf *original,
    apfs_nx_spaceman_ranges_output *output)
{
    if (!sm || !original || !output || !blocks)
        return APFS_RANGE_INVALID;
    apfs_nx_spaceman_ranges_output r = {
        .bitmap_start = le64(sm + 0xa8),
        .pool_start = le64(sm + 0xb0),
        .pool_raw_count = le64(sm + 0x98),
        .bitmap_raw_count = le32(sm + 0xa4),
        .bitmap_result = -1, .pool_result = -1,
        .after_bitmap = *original, .after_pool = *original
    };
    r.bitmap_is_tree = r.bitmap_raw_count >> 31;
    r.pool_is_tree = (uint32_t)(r.pool_raw_count >> 63);
    r.bitmap_count = r.bitmap_raw_count & UINT32_C(0x7fffffff);
    r.pool_count_argument = r.pool_raw_count & UINT64_C(0x7fffffffffffffff);
    r.pool_count = r.pool_count_argument & UINT32_C(0x7fffffff);

    enum apfs_range_result status = APFS_RANGE_NEEDS_SPLIT;
    if (r.bitmap_is_tree)
        goto done;
    status = apfs_nx_range_add(&r.after_bitmap, blocks, r.bitmap_start, r.bitmap_count);
    r.bitmap_result = status;
    if (status)
        goto done;
    r.completed = 1;
    r.after_pool = r.after_bitmap;
    if (r.pool_is_tree) {
        status = APFS_RANGE_NEEDS_SPLIT;
        goto done;
    }
    status = apfs_nx_range_add(&r.after_pool, blocks, r.pool_start, r.pool_count);
    r.pool_result = status;
    if (!status)
        r.completed = 2;
done:
    *output = r;
    return status;
}
