#ifndef APFS_NX_TRANSACTION_INIT_H
#define APFS_NX_TRANSACTION_INIT_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define APFS_NX_TX_BLOCK 4096u
#define APFS_NX_TX_STOCK 8u
#define APFS_NX_TX_NODES 4u

typedef struct { uint64_t first, last_slot; } apfs_nx_tx_queue;

typedef struct {
    uint32_t mutex_type, mutex_group_bits;
    uint64_t mutex_owner;
    uint64_t xid, reserved_18;
    uint32_t count, capacity;
    uint32_t descriptor_blocks, data_blocks;
    uint32_t next_descriptor, next_data;
    uint32_t stable_descriptor, stable_data;
    apfs_nx_tx_queue allocated, spare;
    uint8_t reserved_60[0x70];
    uint64_t field_d0;
    uint8_t reserved_d8[0x10];
} apfs_nx_transaction_image;

typedef struct {
    uint64_t next, previous_slot;
    uint8_t reserved_10[0x28];
    uint64_t buffer_a, buffer_b;
    uint8_t reserved_48[0x48];
} apfs_nx_transaction_node_image;

typedef struct {
    uint64_t nx_address, requested_xid;
    uint64_t apfs_bytes_before, io_bytes_before;
    uint64_t transaction_slots[APFS_NX_TX_STOCK];
    uint64_t node_slots[APFS_NX_TX_STOCK];
    uint64_t data_slots[APFS_NX_TX_STOCK];
    uint32_t transaction_count, node_count, data_count;
    uint32_t group_bits, group_mutex_count;
    uint32_t stable_descriptor, stable_data;
    uint8_t read_only, nx_flag_130, nx_flag_131;
} apfs_nx_transaction_init_config;

typedef struct {
    uint64_t transaction_address, output_slot_address, output_slot_value;
    uint64_t node_addresses[APFS_NX_TX_NODES];
    uint64_t buffer_addresses[APFS_NX_TX_STOCK];
    uint64_t apfs_bytes_after, io_bytes_after;
    uint32_t group_mutex_count_after;
    uint32_t transaction_remaining, node_remaining, data_remaining;
    apfs_nx_transaction_image returned, published;
    apfs_nx_transaction_node_image nodes[APFS_NX_TX_NODES];
    uint8_t buffers[APFS_NX_TX_STOCK][APFS_NX_TX_BLOCK];
} apfs_nx_transaction_init_output;

/* Normal writable A80C1FC -> A80C334 -> A7ED6A8 -> A7ED8AC model.
 * Header bytes and requested XID are inputs. The three magazines are listed
 * in stock order: allocation pops the highest used index. Raw data pages
 * are supplied in the same stock order through data_seed. The data allocator
 * used here does not zero pages: the output preserves those supplied bytes.
 * Typed transaction/node objects start zeroed, then receive fields/links.
 *
 * returned is the 232-byte image at A7ED6A8; published contains the caller's
 * stable descriptor/data indices transferred into +0x38/+0x3c at A7ED8AC.
 * All guest addresses come from config; none are dereferenced on the host.
 * Accounting covers APFS allocation bytes, raw I/O allocation bytes, one
 * mutex group increment and consumed magazine counts. Allocator internals
 * (zone metadata, tags, stats and locks) are outside this image model.
 *
 * Return 0 on success, 12 on insufficient stock, 22 for invalid arguments,
 * or 45 for paths outside this model (non-4096 blocks, readonly/mode flags,
 * refcounted lock groups). Errors leave output untouched. No allocations,
 * I/O, instruction execution or real mount state are created. Arguments
 * must be disjoint caller-owned objects with complete indicated sizes. */
int apfs_nx_transaction_init(const apfs_nx_transaction_init_config *config,
    const uint8_t nxsb[APFS_NX_TX_BLOCK],
    const uint8_t data_seed[APFS_NX_TX_STOCK][APFS_NX_TX_BLOCK],
    apfs_nx_transaction_init_output *output);

#ifdef __cplusplus
}
#endif
#endif
