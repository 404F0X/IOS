#ifndef APFS_NX_METAZONE_H
#define APFS_NX_METAZONE_H
#include <stddef.h>
#include <stdint.h>

#define APFS_NX_METAZONE_SM_SIZE 0x430u
#define APFS_NX_METAZONE_BLOCK_SIZE 4096u

typedef struct {
    uint64_t nx_address, spaceman_address, data_address, allocation_address;
    uint64_t apfs_bytes_before, io_bytes_before;
    uint32_t mutex_thread_id;
    uint8_t nx_flag_137;
    char device_name[64];
} apfs_nx_metazone_config;

typedef struct {
    uint8_t spaceman[APFS_NX_METAZONE_SM_SIZE];
    uint8_t table[APFS_NX_METAZONE_BLOCK_SIZE];
    uint64_t reserved_blocks, start, middle, end;
    uint64_t apfs_bytes_after, io_bytes_after;
    uint64_t setup_pc, argument_nx, argument_spaceman;
    uint64_t first_changed_chunk, last_changed_chunk;
    char message[256];
} apfs_nx_metazone_output;

/* Exact unsigned capacity arithmetic from 21G93 A76B0C0..A76B1EC.
 * Overflowing device-byte multiplication selects the original 4 TiB fallback.
 * Below the minimum-size diagnostic branch, return zero. Block size zero
 * returns zero. This function does not read or modify filesystem state. */
uint64_t apfs_nx_metazone_blocks(uint64_t total_blocks, uint32_t block_size);

/* Ordinary attached, single-device, previously empty metazone initialization:
 * A7ED8AC -> A76B074..A76B314 -> A76ABA4..A76B054 -> A7CF214.
 * The NX/spaceman lookup, lifetime primitives, allocator and logger remain
 * external services. The uncontended spaceman mutex owner is modeled using
 * the explicit thread ID. Source objects and chunk words are caller inputs;
 * the new raw 4096-byte allocation preserves table_seed exactly. Its address
 * and both successful-allocation accounting increments are explicit here.
 * All virtual addresses are numbers, never host pointers.
 *
 * Return 0 on success, 22 for invalid arguments, 45 for paths outside scope.
 * Host inputs/output storage must be disjoint, except chunk_words and
 * result_chunks may be identical. Errors leave outputs untouched. Extra
 * chunk capacity is untouched. Detailed zone metadata, lifetime primitives,
 * log-buffer/timestamp effects, live stack/registers and PAC are not modeled.
 */
int apfs_nx_metazone_initialize(const apfs_nx_metazone_config *,
    const uint8_t spaceman[APFS_NX_METAZONE_SM_SIZE],
    const uint8_t data[APFS_NX_METAZONE_BLOCK_SIZE],
    const uint8_t table_seed[APFS_NX_METAZONE_BLOCK_SIZE],
    const uint32_t *chunk_words, size_t chunk_count,
    apfs_nx_metazone_output *, uint32_t *result_chunks, size_t result_capacity);
#endif
