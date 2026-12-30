#include "apfs_restore_volume.h"
#include "apfs_nx_select.h"
#include <string.h>

enum { BS = APFS_RESTORE_BLOCK_SIZE, TRAILER = 40, TOC = 56, OMAP_PAIR = 16 };

static uint16_t le16(const uint8_t *p)
{
    return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t le32(const uint8_t *p)
{
    return le16(p) | ((uint32_t)le16(p + 2) << 16);
}

static uint64_t le64(const uint8_t *p)
{
    return le32(p) | ((uint64_t)le32(p + 4) << 32);
}

/* Same data interval as A70E9F8. Accumulate in scalar order, independently
 * of the 16-word vector batches used by the device kernel. */
static uint64_t object_sum(const uint8_t block[BS])
{
    uint64_t sum = 0, weighted = 0;
    for (unsigned j = 8; j < BS; j += 4) {
        sum += le32(block + j);
        weighted += sum;
    }
    const uint64_t low = UINT32_MAX - (sum + weighted) % UINT32_MAX;
    const uint64_t high = UINT32_MAX - (sum + low) % UINT32_MAX;
    return (high << 32) | low;
}

typedef struct {
    apfs_restore_read read;
    void *context;
    uint64_t limit, *last;
    uint8_t raw[BS];
} medium;

static enum apfs_restore_status fetch(medium *m, uint64_t block, unsigned kind)
{
    *m->last = block;
    if (block >= m->limit)
        return APFS_RESTORE_FORMAT;
    if (m->read(m->context, block, m->raw) != 1)
        return APFS_RESTORE_MISSING;
    if (object_sum(m->raw) != le64(m->raw))
        return APFS_RESTORE_CHECKSUM;
    return le16(m->raw + 0x18) == kind ? APFS_RESTORE_OK : APFS_RESTORE_FORMAT;
}

static enum apfs_restore_status lookup(const uint8_t *node, apfs_restore_volume *v,
    uint64_t referencing_xid)
{
    if (le64(node + 8) != v->tree || !le64(node + 16) ||
        le64(node + 16) > referencing_xid ||
        le32(node + 28) != 11)
        return APFS_RESTORE_FORMAT;
    /* Fixed-key root leaf. Key offsets start after the TOC. Value
     * offsets run backward from the root's btree_info trailer. */
    if ((le16(node + 32) & 7) != 7 || le16(node + 34) ||
        le32(node + BS - 36) != BS || le32(node + BS - 32) != OMAP_PAIR ||
        le32(node + BS - 28) != OMAP_PAIR)
        return APFS_RESTORE_UNSUPPORTED;
    const uint32_t n = le32(node + 36);
    const unsigned toc = TOC + le16(node + 40);
    const unsigned keys = toc + le16(node + 42);
    if (keys > BS - TRAILER || n > (keys - toc) / 4)
        return APFS_RESTORE_FORMAT;
    const uint8_t *selected = NULL;
    for (uint32_t i = 0; i < n; i++) {
        const uint8_t *slot = node + toc + 4 * i;
        const unsigned ko = keys + le16(slot), vo = le16(slot + 2);
        if (ko + OMAP_PAIR > BS - TRAILER || vo < OMAP_PAIR || vo > BS - TRAILER - keys)
            return APFS_RESTORE_FORMAT;
        const uint64_t oid = le64(node + ko), tx = le64(node + ko + 8);
        if (oid == v->volume_oid && tx <= v->xid && (!selected || tx > v->volume_xid)) {
            v->volume_xid = tx;
            selected = node + BS - TRAILER - vo;
        }
    }
    if (!selected)
        return APFS_RESTORE_NOT_FOUND;
    if (le32(selected) != 0 || le32(selected + 4) != BS)
        return APFS_RESTORE_UNSUPPORTED;
    v->volume_block = le64(selected + 8);
    return APFS_RESTORE_OK;
}

static enum apfs_restore_status select_volume(const uint8_t *p,
    uint32_t volume_index, apfs_restore_volume *v)
{
    const uint32_t slots = le32(p + 0xb4);
    if (slots > 100) return APFS_RESTORE_FORMAT;
    if (volume_index >= slots) return APFS_RESTORE_NOT_FOUND;
    v->volume_oid = le64(p + 0xb8 + 8 * volume_index);
    if (!v->volume_oid) return APFS_RESTORE_NOT_FOUND;
    v->omap = le64(p + 0xa0);
    return APFS_RESTORE_OK;
}

static enum apfs_restore_status read_omap_volume(medium *m, uint32_t volume_index,
    apfs_restore_volume *v, apfs_restore_volume *out)
{
    const uint8_t *p = m->raw;
    enum apfs_restore_status status = fetch(m, v->omap, 11);
    if (status) return status;
    /* The saved XID-422 checkpoint references an unchanged XID-419 OMAP
     * and root leaf. Physical metadata can be inherited from an earlier
     * transaction; require nonzero XIDs bounded by the referencing object. */
    const uint64_t omap_xid = le64(p + 16);
    if (le64(p + 8) != v->omap || !omap_xid || omap_xid > v->xid)
        return APFS_RESTORE_FORMAT;
    v->tree = le64(p + 48);
    status = fetch(m, v->tree, 2);
    if (status) return status;
    status = lookup(p, v, omap_xid);
    if (status) return status;
    status = fetch(m, v->volume_block, 13);
    if (status) return status;
    if (memcmp(p + 32, "APSB", 4) || le64(p + 8) != v->volume_oid ||
        le64(p + 16) != v->volume_xid || le32(p + 36) != volume_index)
        return APFS_RESTORE_FORMAT;
    v->fs_flags = le64(p + 0x108);
    v->incompatible = le64(p + 0x38);
    for (unsigned i = 0; i < 3; i++)
        v->tree_types[i] = le32(p + 0x74 + 4 * i);
    memcpy(v->name, p + 0x2c0, sizeof v->name);
    if (!memchr(v->name, 0, sizeof v->name)) return APFS_RESTORE_FORMAT;
    memcpy(v->superblock, p, BS);
    *out = *v;
    return APFS_RESTORE_OK;
}

enum apfs_restore_status apfs_restore_read_volume(apfs_restore_read read, void *context,
    uint32_t volume_index, apfs_restore_volume *out, uint64_t *last_block)
{
    if (!read || !out || !last_block)
        return APFS_RESTORE_FORMAT;
    medium m = {.read = read, .context = context, .limit = 1, .last = last_block};
    apfs_restore_volume v = {0};
    const uint8_t *p = m.raw;
    enum apfs_restore_status status = fetch(&m, 0, 1);
    if (status) return status;
    if (memcmp(p + 32, "NXSB", 4) || le64(p + 8) != 1)
        return APFS_RESTORE_FORMAT;
    if (le32(p + 36) != BS || (le64(p + 64) & ~UINT64_C(2)))
        return APFS_RESTORE_UNSUPPORTED;
    v.blocks = m.limit = le64(p + 40);
    v.xid = le64(p + 16);
    uint8_t uuid[16];
    memcpy(uuid, p + 72, sizeof uuid);
    const uint32_t count = le32(p + 104), index = le32(p + 136), length = le32(p + 140);
    const uint64_t base = le64(p + 112);
    if (count & UINT32_C(0x80000000) || length != 2)
        return APFS_RESTORE_UNSUPPORTED;
    if (count < 8 || count > 4096 || index >= count || !base ||
        base >= v.blocks || count > v.blocks - base)
        return APFS_RESTORE_FORMAT;
    v.checkpoint_map = base + index;
    v.checkpoint = base + (index + 1) % count;
    status = fetch(&m, v.checkpoint_map, 12);
    if (status) return status;
    if (le64(p + 16) != v.xid) return APFS_RESTORE_FORMAT;
    status = fetch(&m, v.checkpoint, 1);
    if (status) return status;
    if (memcmp(p + 32, "NXSB", 4) || memcmp(uuid, p + 72, sizeof uuid) ||
        le64(p + 16) != v.xid || le32(p + 36) != BS || le64(p + 40) != v.blocks)
        return APFS_RESTORE_FORMAT;
    status = select_volume(p, volume_index, &v);
    if (status) return status;
    return read_omap_volume(&m, volume_index, &v, out);
}

static int scan_read(void *context, uint64_t block, uint8_t *out)
{
    medium *m = context;
    *m->last = block;
    return block < m->limit && m->read(m->context, block, out) == 1;
}

enum apfs_restore_status apfs_restore_scan_volume(apfs_restore_read read, void *context,
    uint32_t volume_index, apfs_restore_volume *out, uint64_t *last_block)
{
    if (!read || !out || !last_block)
        return APFS_RESTORE_FORMAT;
    medium m = {.read = read, .context = context, .limit = 1, .last = last_block};
    apfs_restore_volume v = {0};
    const uint8_t *p = m.raw;
    enum apfs_restore_status status = fetch(&m, 0, 1);
    if (status) return status;
    if (memcmp(p + 32, "NXSB", 4) || le64(p + 8) != 1 ||
        le32(p + 24) != APFS_NX_SELECT_NX_TYPE || le32(p + 28))
        return APFS_RESTORE_FORMAT;
    if (le32(p + 36) != BS || (le64(p + 64) & ~UINT64_C(2)))
        return APFS_RESTORE_UNSUPPORTED;
    v.blocks = m.limit = le64(p + 40);
    const uint32_t count = le32(p + 0x68);
    const uint64_t base = le64(p + 0x70);
    if (count & UINT32_C(0x80000000))
        return APFS_RESTORE_UNSUPPORTED;
    if (count < 8 || count > 4096 || !base || base >= v.blocks || count > v.blocks - base)
        return APFS_RESTORE_FORMAT;
    uint8_t primary[BS];
    memcpy(primary, p, sizeof primary);
    apfs_nx_select_result selected;
    const enum apfs_nx_select_status scan = apfs_nx_select(scan_read, &m, primary, &selected);
    if (scan == APFS_NX_SELECT_NOT_FOUND)
        return APFS_RESTORE_NOT_FOUND;
    if (scan != APFS_NX_SELECT_OK)
        return APFS_RESTORE_FORMAT;
    if (selected.type != APFS_NX_SELECT_NX_TYPE)
        return APFS_RESTORE_FORMAT;
    v.checkpoint = selected.physical_block;
    v.xid = selected.xid;
    status = fetch(&m, v.checkpoint, 1);
    if (status) return status;
    if (le32(p + 24) != APFS_NX_SELECT_NX_TYPE || le32(p + 28) ||
        memcmp(p + 32, "NXSB", 4) || le64(p + 8) != le64(primary + 8) ||
        memcmp(p + 72, primary + 72, 16) || le64(p + 16) != v.xid ||
        le32(p + 36) != BS || le64(p + 40) != v.blocks ||
        le32(p + 0x68) != count || le64(p + 0x70) != base)
        return APFS_RESTORE_FORMAT;
    if (le64(p + 64) & ~UINT64_C(2))
        return APFS_RESTORE_UNSUPPORTED;
    const uint32_t index = le32(p + 0x88), length = le32(p + 0x8c);
    if (length != 2)
        return APFS_RESTORE_UNSUPPORTED;
    if (index >= count || (index + 1) % count != selected.slot)
        return APFS_RESTORE_FORMAT;
    v.checkpoint_map = base + index;
    status = select_volume(p, volume_index, &v);
    if (status) return status;
    status = fetch(&m, v.checkpoint_map, 12);
    if (status) return status;
    if (le32(p + 24) != APFS_NX_SELECT_MAP_TYPE || le32(p + 28) ||
        le64(p + 16) != v.xid)
        return APFS_RESTORE_FORMAT;
    return read_omap_volume(&m, volume_index, &v, out);
}
