#include "apfs_nx_select.h"

#include <stddef.h>

static uint32_t le32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 |
        (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static uint64_t le64(const uint8_t *p)
{
    return le32(p) | (uint64_t)le32(p + 4) << 32;
}

/* Scalar APFS Fletcher construction over bytes [8,4096), independent of
 * the KC checksum routine's vector batches. */
static int checksum_valid(const uint8_t block[APFS_NX_SELECT_BLOCK_SIZE])
{
    uint64_t sum = 0, weighted = 0;
    for (size_t i = 8; i < APFS_NX_SELECT_BLOCK_SIZE; i += 4) {
        sum += le32(block + i);
        weighted += sum;
    }
    const uint64_t low = UINT32_MAX - (sum + weighted) % UINT32_MAX;
    const uint64_t high = UINT32_MAX - (sum + low) % UINT32_MAX;
    return le64(block) == (high << 32 | low);
}

enum apfs_nx_select_status apfs_nx_select(apfs_nx_select_read read,
    void *context, const uint8_t nxsb[APFS_NX_SELECT_BLOCK_SIZE],
    apfs_nx_select_result *out)
{
    if (!read || !nxsb || !out || le32(nxsb + 0x24) != APFS_NX_SELECT_BLOCK_SIZE)
        return APFS_NX_SELECT_INVALID;
    const uint32_t descriptor_blocks = le32(nxsb + 0x68);
    const uint32_t count = descriptor_blocks & UINT32_C(0x7fffffff);
    if (count && (descriptor_blocks & UINT32_C(0x80000000)))
        return APFS_NX_SELECT_UNSUPPORTED;
    const uint64_t base = le64(nxsb + 0x70);
    apfs_nx_select_result r = {.slot = UINT32_MAX};
    uint8_t block[APFS_NX_SELECT_BLOCK_SIZE];
    for (uint32_t slot = 0; slot < count; ++slot) {
        const uint64_t physical = base + slot;
        ++r.read_attempts;
        if (read(context, physical, block) != 1) {
            ++r.read_failures;
            continue;
        }
        const uint32_t type = le32(block + 0x18);
        if (!type) {
            ++r.empty_slots;
            continue;
        }
        if (type != APFS_NX_SELECT_NX_TYPE && type != APFS_NX_SELECT_MAP_TYPE) {
            ++r.wrong_types;
            continue;
        }
        if (!checksum_valid(block)) {
            ++r.bad_checksums;
            continue;
        }
        if (le32(block + 0x1c)) {
            ++r.wrong_subtypes;
            continue;
        }
        const uint64_t xid = le64(block + 0x10);
        if (!xid) {
            ++r.zero_xids;
            continue;
        }
        if (xid < r.xid || (xid == r.xid && r.type == APFS_NX_SELECT_NX_TYPE &&
                type != APFS_NX_SELECT_NX_TYPE))
            continue;
        r.slot = slot;
        r.type = type;
        r.xid = xid;
        r.physical_block = physical;
    }
    *out = r;
    return r.xid ? APFS_NX_SELECT_OK : APFS_NX_SELECT_NOT_FOUND;
}
