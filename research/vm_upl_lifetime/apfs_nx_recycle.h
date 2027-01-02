#ifndef APFS_NX_RECYCLE_H
#define APFS_NX_RECYCLE_H

#include <stdint.h>

#define APFS_NX_RECYCLE_HEADER_SIZE 0x150u
#define APFS_NX_RECYCLE_PAGE_SIZE 4096u

/* Caller-owned guest addresses are values, never host pointers. This model
 * covers a metadata cache miss with one detached BQ_EMPTY header and one
 * available 4 KiB data allocation. All list heads are initially empty except
 * BQ_EMPTY and invalhash, which both contain that same unique header. */
struct apfs_nx_recycle_input {
    uint64_t buffer_address, empty_address, invalid_address;
    uint64_t hash_table_address, hash_mask, vnode_address, logical_block;
    uint64_t backing_address, callback_address, callback_context;
    uint64_t empty_first, empty_last, invalid_first;
    uint64_t bucket_first, vnode_clean_first, mutex_owner;
    uint64_t allocated_bytes, freed_bytes, misses, incore_count;
    uint32_t busy_count, device_number, available_pages, vnode_type;
};

struct apfs_nx_recycle_output {
    uint64_t buffer_address, empty_first, empty_last, invalid_first;
    uint64_t bucket_address, bucket_first, vnode_clean_first, mutex_owner;
    uint64_t allocated_bytes, freed_bytes, misses, incore_count;
    uint32_t busy_count, available_pages;
    uint8_t header[APFS_NX_RECYCLE_HEADER_SIZE];
    uint8_t data[APFS_NX_RECYCLE_PAGE_SIZE];
};

/* Stops at buf_bawrite entry: BL_BUSY stays set and the buffer is associated
 * with the vnode's clean list. No device strategy/completion is simulated.
 * Header offsets describe the saved 21G101 arm64 ABI. The source page is
 * copied verbatim. Callback registration uses the caller's pointer value.
 * Returns 0, EINVAL (22), ENOMEM (12), or unsupported input (45).
 * On any error, output and all inputs remain unchanged. */
int apfs_nx_recycle_reference(const struct apfs_nx_recycle_input *input,
    const uint8_t old_header[APFS_NX_RECYCLE_HEADER_SIZE],
    const uint8_t source_page[APFS_NX_RECYCLE_PAGE_SIZE],
    struct apfs_nx_recycle_output *output);

#endif
