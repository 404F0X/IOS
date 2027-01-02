#include "apfs_nx_transaction_init.h"

#include <stddef.h>
#include <string.h>

#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "APFS transaction images require a little-endian host"
#endif

_Static_assert(sizeof(apfs_nx_transaction_image) == 232, "transaction size");
_Static_assert(sizeof(apfs_nx_transaction_node_image) == 144, "node size");
_Static_assert(offsetof(apfs_nx_transaction_image, allocated) == 0x40, "queue offset");
_Static_assert(offsetof(apfs_nx_transaction_image, stable_descriptor) == 0x38, "stable offset");
_Static_assert(offsetof(apfs_nx_transaction_node_image, buffer_a) == 0x38, "buffer offset");

static uint32_t le32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 |
        (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static int address(uint64_t p, uint64_t size)
{
    return p && !(p & 7) && p <= UINT64_MAX-size;
}

int apfs_nx_transaction_init(const apfs_nx_transaction_init_config *c,
    const uint8_t nxsb[APFS_NX_TX_BLOCK],
    const uint8_t seed[APFS_NX_TX_STOCK][APFS_NX_TX_BLOCK],
    apfs_nx_transaction_init_output *out)
{
    if (!c || !nxsb || !seed || !out || !address(c->nx_address, 0xe0) ||
        c->transaction_count > APFS_NX_TX_STOCK || c->node_count > APFS_NX_TX_STOCK ||
        c->data_count > APFS_NX_TX_STOCK)
        return 22;
    if (le32(nxsb+0x24) != APFS_NX_TX_BLOCK || c->read_only ||
        c->nx_flag_130 || c->nx_flag_131 || (c->group_bits >> 31))
        return 45;
    if (!c->transaction_count || c->node_count < APFS_NX_TX_NODES || c->data_count < APFS_NX_TX_STOCK)
        return 12;
    const uint64_t tx = c->transaction_slots[c->transaction_count-1];
    if (!address(tx, sizeof(apfs_nx_transaction_image)))
        return 22;
    for (unsigned i = 0; i < APFS_NX_TX_NODES; ++i)
        if (!address(c->node_slots[c->node_count-1-i], sizeof(apfs_nx_transaction_node_image)))
            return 22;
    for (unsigned i = 0; i < APFS_NX_TX_STOCK; ++i)
        if (!address(c->data_slots[c->data_count-1-i], APFS_NX_TX_BLOCK))
            return 22;
    const uint64_t data_bytes = APFS_NX_TX_STOCK * (uint64_t)APFS_NX_TX_BLOCK;
    const uint64_t all_bytes = sizeof(apfs_nx_transaction_image) +
        APFS_NX_TX_NODES * sizeof(apfs_nx_transaction_node_image) + data_bytes;
    if (c->apfs_bytes_before > UINT64_MAX-all_bytes || c->io_bytes_before > UINT64_MAX-data_bytes)
        return 22;

    memset(out, 0, sizeof(*out));
    out->transaction_address = out->output_slot_value = tx;
    out->output_slot_address = c->nx_address + 0xd8;
    out->apfs_bytes_after = c->apfs_bytes_before + all_bytes;
    out->io_bytes_after = c->io_bytes_before + data_bytes;
    out->group_mutex_count_after = c->group_mutex_count + UINT32_C(1);
    out->transaction_remaining = c->transaction_count-1;
    out->node_remaining = c->node_count-APFS_NX_TX_NODES;
    out->data_remaining = c->data_count-APFS_NX_TX_STOCK;
    apfs_nx_transaction_image *t = &out->returned;
    t->mutex_type = 0x22000000;
    t->mutex_group_bits = c->group_bits;
    t->xid = c->requested_xid;
    t->capacity = (APFS_NX_TX_BLOCK-40)/40;
    t->descriptor_blocks = le32(nxsb+0x68) & UINT32_C(0x7fffffff);
    t->data_blocks = le32(nxsb+0x6c) & UINT32_C(0x7fffffff);
    t->next_descriptor = le32(nxsb+0x80);
    t->next_data = le32(nxsb+0x84);
    t->stable_descriptor = t->descriptor_blocks;
    t->stable_data = t->data_blocks;
    t->spare.last_slot = tx+0x50;
    for (unsigned i = 0; i < APFS_NX_TX_STOCK; ++i) {
        const unsigned at = c->data_count-1-i;
        out->buffer_addresses[i] = c->data_slots[at];
        memcpy(out->buffers[i], seed[at], APFS_NX_TX_BLOCK);
    }
    for (unsigned i = 0; i < APFS_NX_TX_NODES; ++i) {
        out->node_addresses[i] = c->node_slots[c->node_count-1-i];
        apfs_nx_transaction_node_image *n = &out->nodes[i];
        n->previous_slot = i ? out->node_addresses[i-1] : tx+0x40;
        n->buffer_a = out->buffer_addresses[2*i];
        n->buffer_b = out->buffer_addresses[2*i+1];
        if (i)
            out->nodes[i-1].next = out->node_addresses[i];
    }
    t->allocated.first = out->node_addresses[0];
    t->allocated.last_slot = out->node_addresses[APFS_NX_TX_NODES-1];
    out->published = *t;
    out->published.stable_descriptor = c->stable_descriptor;
    out->published.stable_data = c->stable_data;
    return 0;
}
