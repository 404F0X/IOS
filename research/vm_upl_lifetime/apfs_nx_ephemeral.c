#include "apfs_nx_ephemeral.h"

#include <stdlib.h>
#include <string.h>

enum { BS = APFS_NX_EPHEMERAL_BLOCK_SIZE, MAP_HEADER = 40, MAP_ENTRY = 40 };

static uint32_t le32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 |
        (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static uint64_t le64(const uint8_t *p)
{
    return le32(p) | (uint64_t)le32(p + 4) << 32;
}

static int checksum_valid(const uint8_t *raw)
{
    uint64_t sum = 0, weighted = 0;
    for (unsigned i = 8; i < BS; i += 4) {
        sum += le32(raw + i);
        weighted += sum;
    }
    const uint64_t low = UINT32_MAX - (sum + weighted) % UINT32_MAX;
    const uint64_t high = UINT32_MAX - (sum + low) % UINT32_MAX;
    return le64(raw) == (high << 32 | low);
}

static enum apfs_nx_ephemeral_status fetch(apfs_nx_select_read read, void *context,
    uint64_t physical, uint8_t *raw, uint64_t *last)
{
    *last = physical;
    if (read(context, physical, raw) != 1)
        return APFS_NX_EPHEMERAL_MISSING;
    return checksum_valid(raw) ? APFS_NX_EPHEMERAL_OK : APFS_NX_EPHEMERAL_CHECKSUM;
}

static int valid_ring(uint64_t base, uint32_t count, uint64_t blocks)
{
    return base && count && base < blocks && count <= blocks - base;
}

enum apfs_nx_ephemeral_status apfs_nx_ephemeral_load(apfs_nx_select_read read,
    void *context, const uint8_t nxsb[BS], apfs_nx_ephemeral_record *records,
    size_t capacity, apfs_nx_ephemeral_metadata *metadata, uint64_t *last)
{
    if (!read || !nxsb || !metadata || !last)
        return APFS_NX_EPHEMERAL_FORMAT;
    if (!checksum_valid(nxsb))
        return APFS_NX_EPHEMERAL_CHECKSUM;
    if (le32(nxsb + 24) != APFS_NX_SELECT_NX_TYPE || le32(nxsb + 28) ||
        le64(nxsb + 8) != 1 || memcmp(nxsb + 32, "NXSB", 4) || !le64(nxsb + 16))
        return APFS_NX_EPHEMERAL_FORMAT;
    if (le32(nxsb + 36) != BS || (le64(nxsb + 64) & ~UINT64_C(2)))
        return APFS_NX_EPHEMERAL_UNSUPPORTED;

    const uint64_t descriptor_base = le64(nxsb + 0x70);
    apfs_nx_ephemeral_metadata m = {
        .checkpoint_xid = le64(nxsb + 16), .container_blocks = le64(nxsb + 40),
        .data_base = le64(nxsb + 0x78), .descriptor_blocks = le32(nxsb + 0x68),
        .descriptor_index = le32(nxsb + 0x88), .data_blocks = le32(nxsb + 0x6c),
        .data_start = le32(nxsb + 0x90), .data_active = le32(nxsb + 0x94)
    };
    if ((m.descriptor_blocks | m.data_blocks) & UINT32_C(0x80000000) ||
        le32(nxsb + 0x8c) != 2)
        return APFS_NX_EPHEMERAL_UNSUPPORTED;
    if (m.descriptor_blocks < 2 ||
        !valid_ring(descriptor_base, m.descriptor_blocks, m.container_blocks) ||
        m.descriptor_index >= m.descriptor_blocks ||
        !valid_ring(m.data_base, m.data_blocks, m.container_blocks) ||
        m.data_start >= m.data_blocks || m.data_active > m.data_blocks)
        return APFS_NX_EPHEMERAL_FORMAT;
    m.checkpoint_map = descriptor_base + m.descriptor_index;
    m.checkpoint_nxsb = descriptor_base + (m.descriptor_index + 1) % m.descriptor_blocks;

    uint8_t map[BS];
    enum apfs_nx_ephemeral_status status = fetch(read, context, m.checkpoint_map, map, last);
    if (status) return status;
    if (le32(map + 24) != APFS_NX_SELECT_MAP_TYPE || le32(map + 28) ||
        le64(map + 8) != m.checkpoint_map || le64(map + 16) != m.checkpoint_xid)
        return APFS_NX_EPHEMERAL_FORMAT;
    m.map_flags = le32(map + 32);
    m.record_count = le32(map + 36);
    if (m.map_flags != 1)
        return APFS_NX_EPHEMERAL_UNSUPPORTED;
    if (m.record_count > APFS_NX_EPHEMERAL_MAX_RECORDS || m.record_count != m.data_active)
        return APFS_NX_EPHEMERAL_FORMAT;
    if (capacity < m.record_count)
        return APFS_NX_EPHEMERAL_CAPACITY;
    if (m.record_count && !records)
        return APFS_NX_EPHEMERAL_FORMAT;
    if (!m.record_count) {
        *metadata = m;
        return APFS_NX_EPHEMERAL_OK;
    }
    apfs_nx_ephemeral_record *staged = calloc(m.record_count, sizeof(*staged));
    if (!staged)
        return APFS_NX_EPHEMERAL_NOMEM;
    for (uint32_t i = 0; i < m.record_count; ++i) {
        const uint8_t *entry = map + MAP_HEADER + i * MAP_ENTRY;
        const uint32_t type = le32(entry), bytes = le32(entry + 8);
        const uint64_t physical = le64(entry + 32);
        if ((type >> 30) != 2 || bytes != BS) {
            status = APFS_NX_EPHEMERAL_UNSUPPORTED;
            goto done;
        }
        if (physical < m.data_base || physical - m.data_base >= m.data_blocks ||
            !le64(entry + 24)) {
            status = APFS_NX_EPHEMERAL_FORMAT;
            goto done;
        }
        const uint32_t index = (uint32_t)(physical - m.data_base);
        const uint32_t order = (uint32_t)(((uint64_t)index + m.data_blocks - m.data_start) % m.data_blocks);
        if (order >= m.data_active || staged[order].bytes) {
            status = APFS_NX_EPHEMERAL_FORMAT;
            goto done;
        }
        staged[order] = (apfs_nx_ephemeral_record){
            .fs_oid = le64(entry + 16), .oid = le64(entry + 24),
            .physical_block = physical, .type = type, .subtype = le32(entry + 4),
            .bytes = bytes, .map_index = i, .ring_index = index
        };
        for (uint32_t j = 0; j < m.record_count; ++j) {
            if (j != order && staged[j].bytes && staged[j].fs_oid == staged[order].fs_oid &&
                staged[j].oid == staged[order].oid) {
                status = APFS_NX_EPHEMERAL_FORMAT;
                goto done;
            }
        }
    }
    for (uint32_t i = 0; i < m.record_count; ++i) {
        apfs_nx_ephemeral_record *r = staged + i;
        status = fetch(read, context, r->physical_block, r->data, last);
        if (status) goto done;
        r->checksum = le64(r->data);
        r->xid = le64(r->data + 16);
        if (le64(r->data + 8) != r->oid || le32(r->data + 24) != r->type ||
            le32(r->data + 28) != r->subtype || !r->xid || r->xid > m.checkpoint_xid) {
            status = APFS_NX_EPHEMERAL_FORMAT;
            goto done;
        }
    }
    memcpy(records, staged, m.record_count * sizeof(*records));
    *metadata = m;
done:
    free(staged);
    return status;
}
