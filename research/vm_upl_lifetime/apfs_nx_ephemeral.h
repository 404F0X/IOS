#ifndef APFS_NX_EPHEMERAL_H
#define APFS_NX_EPHEMERAL_H

#include "apfs_nx_select.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define APFS_NX_EPHEMERAL_BLOCK_SIZE 4096u
#define APFS_NX_EPHEMERAL_MAX_RECORDS ((4096u - 40u) / 40u)

enum apfs_nx_ephemeral_status {
    APFS_NX_EPHEMERAL_OK = 0,
    APFS_NX_EPHEMERAL_MISSING = 1,
    APFS_NX_EPHEMERAL_CHECKSUM = 2,
    APFS_NX_EPHEMERAL_FORMAT = 3,
    APFS_NX_EPHEMERAL_UNSUPPORTED = 4,
    APFS_NX_EPHEMERAL_CAPACITY = 5,
    APFS_NX_EPHEMERAL_NOMEM = 6
};

typedef struct {
    uint64_t fs_oid;
    uint64_t oid;
    uint64_t physical_block;
    uint64_t xid;
    uint64_t checksum;
    uint32_t type;
    uint32_t subtype;
    uint32_t bytes;
    uint32_t map_index;
    uint32_t ring_index; /* physical index relative to data_base */
    uint32_t reserved;
    uint8_t data[APFS_NX_EPHEMERAL_BLOCK_SIZE];
} apfs_nx_ephemeral_record;

typedef struct {
    uint64_t checkpoint_xid;
    uint64_t container_blocks;
    uint64_t checkpoint_map;
    uint64_t checkpoint_nxsb;
    uint64_t data_base;
    uint32_t descriptor_blocks;
    uint32_t descriptor_index;
    uint32_t data_blocks;
    uint32_t data_start;
    uint32_t data_active;
    uint32_t record_count;
    uint32_t map_flags;
} apfs_nx_ephemeral_metadata;

/* Read-only, ordinary file-system model: one flat checkpoint map, one-block
 * ephemeral objects, and an active data interval fully described by that
 * map. Verifies the supplied NXSB, map, geometry, and each object's checksum,
 * type/subtype, OID and nonzero XID <= checkpoint XID. Returns actual object
 * bytes, ordered from data_start through the active data ring, wrapping at
 * data_blocks; map_index preserves the mapping's original position.
 *
 * read follows apfs_nx_select_read: return 1 only for a complete physical
 * 4096-byte block. The map is read first, followed by objects in ring order.
 * No input addresses or expected object identities are hardcoded.
 *
 * capacity counts records. records and metadata are committed only after
 * complete success; unused records remain untouched. last_block records
 * attempted I/O, including failures, and is untouched before the first read.
 * A bounded temporary allocation stages at most MAX_RECORDS records.
 * Host arguments must be disjoint, and nxsb must remain stable during reads.
 *
 * This loads verified records into caller-owned memory. It does not create
 * kernel nx_t/cache state, execute callbacks inside spaceman/reaper objects,
 * or represent a mounted file system. Multi-map intervals, descriptor trees,
 * multi-block objects and internal payload interpretation are outside scope. */
enum apfs_nx_ephemeral_status apfs_nx_ephemeral_load(apfs_nx_select_read read,
    void *context, const uint8_t nxsb[APFS_NX_EPHEMERAL_BLOCK_SIZE],
    apfs_nx_ephemeral_record *records, size_t capacity,
    apfs_nx_ephemeral_metadata *metadata, uint64_t *last_block);

#ifdef __cplusplus
}
#endif
#endif
