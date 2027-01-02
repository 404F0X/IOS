#ifndef APFS_NX_SPACEMAN_RANGES_H
#define APFS_NX_SPACEMAN_RANGES_H

#include "apfs_nx_range_leaf.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint64_t bitmap_start;
    uint64_t bitmap_count;
    uint64_t pool_start;
    uint64_t pool_count;
    uint64_t pool_count_argument; /* caller's low-63-bit count, before helper */
    uint64_t pool_raw_count;
    uint32_t bitmap_raw_count;
    uint32_t bitmap_is_tree;
    uint32_t pool_is_tree;
    uint32_t completed;          /* successful registrations: 0, 1, or 2 */
    int32_t bitmap_result;       /* -1 if outside the flat-range model */
    int32_t pool_result;         /* -1 if not attempted */
    /* Both copies initially equal the original leaf. The second copy
     * retains the first registration if the second registration fails. */
    apfs_nx_range_leaf after_bitmap;
    apfs_nx_range_leaf after_pool;
} apfs_nx_spaceman_ranges_output;

/* Ordinary read-only model of A7EC95C..A7EC9C0's two registrations through
 * A77092C, using a validated, loaded 4096-byte spaceman page and a valid
 * transient single leaf produced by apfs_nx_range_init/add.
 *
 * First: start=sm+0xa8, count=low31(u32(sm+0xa4)); bit31 selects a tree.
 * Second: start=sm+0xb0, caller count=low63(u64(sm+0x98)); bit63 selects a
 * tree. The flat helper at A7709CC additionally masks the count to LOW31,
 * including for the second call. Tree traversal is outside this model.
 *
 * Returns existing APFS_RANGE_* codes. 45 means tree/split outside scope.
 * Null arguments or zero container_blocks leave output unchanged. Other
 * returns publish both page copies and their partial completion metadata;
 * a failed second call preserves the successful first call. Inputs are
 * never modified. No allocation, guest pointer dereference or I/O occurs.
 * This derives page bytes, not kernel lock, object lifetime or mount state. */
enum apfs_range_result apfs_nx_spaceman_ranges_apply(
    const uint8_t spaceman_page[4096], uint64_t container_blocks,
    const apfs_nx_range_leaf *original,
    apfs_nx_spaceman_ranges_output *output);

#ifdef __cplusplus
}
#endif
#endif
