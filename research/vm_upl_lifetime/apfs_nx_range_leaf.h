#ifndef APFS_NX_RANGE_LEAF_H
#define APFS_NX_RANGE_LEAF_H
#include <stdint.h>

/* Transient, fixed-key, single-leaf range tree. This is the 4 KiB in-memory
 * node format before any serialization. Keys and values grow in opposite
 * directions. The four-byte table entries carry the sorted key order. */
typedef struct {
    uint8_t bytes[4096];
} apfs_nx_range_leaf;

enum apfs_range_result {
    APFS_RANGE_OK = 0,
    APFS_RANGE_OVERLAP = 17,
    APFS_RANGE_INVALID = 22,
    APFS_RANGE_NEEDS_SPLIT = 45
};

void apfs_nx_range_init(apfs_nx_range_leaf *leaf, uint64_t object_id);
/* Use a leaf produced by init and subsequent successful insertions.
 * SPLIT is the model's scope boundary. No storage is allocated here. */
enum apfs_range_result apfs_nx_range_add(apfs_nx_range_leaf *leaf,
    uint64_t container_blocks, uint64_t start, uint64_t count);

#endif
