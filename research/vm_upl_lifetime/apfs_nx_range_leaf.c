#include "apfs_nx_range_leaf.h"
#include <string.h>

enum {
    HEADER = 56, TRAILER = 40, KEY = 8, VALUE = 16, SLOT = 4,
    PAGE = sizeof(apfs_nx_range_leaf), FOOT = PAGE - TRAILER,
    TOC = ((PAGE - HEADER) / (KEY + VALUE + SLOT) * SLOT) & ~7,
    KEYS = HEADER + TOC
};

static void store(uint8_t *p, uint64_t v, unsigned n)
{
    for (unsigned i = 0; i < n; ++i)
        p[i] = (uint8_t)(v >> (8 * i));
}

static uint64_t load(const uint8_t *p, unsigned n)
{
    uint64_t v = 0;
    for (unsigned i = 0; i < n; ++i)
        v |= (uint64_t)p[i] << (8 * i);
    return v;
}

void apfs_nx_range_init(apfs_nx_range_leaf *leaf, uint64_t object_id)
{
    uint8_t *p = leaf->bytes;
    memset(p, 0, PAGE);
    store(p + 8, object_id, 8);
    store(p + 24, 0x88000002, 4);
    store(p + 28, 10, 4);
    store(p + 32, 7, 2);
    store(p + 42, TOC, 2);
    store(p + 46, FOOT - KEYS, 2);
    store(p + 48, UINT16_MAX, 2);
    store(p + 52, UINT16_MAX, 2);
    store(p + FOOT, 0x28, 4);
    store(p + FOOT + 4, PAGE, 4);
    store(p + FOOT + 8, KEY, 4);
    store(p + FOOT + 12, VALUE, 4);
    store(p + FOOT + 32, 1, 8);
}

enum apfs_range_result apfs_nx_range_add(apfs_nx_range_leaf *leaf,
    uint64_t container_blocks, uint64_t start, uint64_t count)
{
    if (!leaf || !count || start >= container_blocks || count > container_blocks - start)
        return APFS_RANGE_INVALID;
    uint8_t *p = leaf->bytes;
    const uint32_t n = (uint32_t)load(p + 36, 4);
    if (n >= TOC / SLOT || n >= (FOOT - KEYS) / (KEY + VALUE))
        return APFS_RANGE_NEEDS_SPLIT;
    /* A7706B4 checks the predecessor and successor. Avoid computing an
     * end address when comparing a pair of half-open intervals. */
    uint32_t pos = 0;
    for (; pos < n; ++pos) {
        const uint8_t *slot = p + HEADER + SLOT * pos;
        unsigned back = (unsigned)load(slot + 2, 2);
        if (back < VALUE || back > n * VALUE)
            return APFS_RANGE_INVALID;
        const uint8_t *pair = p + FOOT - back;
        uint64_t previous = load(pair, 8);
        if (previous >= start) {
            if (previous - start < count)
                return APFS_RANGE_OVERLAP;
            break;
        }
        if (start - previous < load(pair + 8, 8))
            return APFS_RANGE_OVERLAP;
    }
    /* Only the TOC moves when the inserted key belongs in the middle. */
    uint8_t *slot = p + HEADER + pos * SLOT;
    memmove(slot + SLOT, slot, (n - pos) * SLOT);
    store(slot, n * KEY, 2);
    store(slot + 2, (n + 1) * VALUE, 2);
    store(p + KEYS + n * KEY, start, KEY);
    uint8_t *pair = p + FOOT - (n + 1) * VALUE;
    store(pair, start, 8);
    store(pair + 8, count, 8);
    store(p + 36, n + 1, 4);
    store(p + 44, (n + 1) * KEY, 2);
    store(p + 46, FOOT - KEYS - (n + 1) * (KEY + VALUE), 2);
    store(p + FOOT + 16, KEY, 4);
    store(p + FOOT + 20, VALUE, 4);
    store(p + FOOT + 24, n + 1, 8);
    return APFS_RANGE_OK;
}
