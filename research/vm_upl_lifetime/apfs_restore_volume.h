#ifndef APFS_RESTORE_VOLUME_H
#define APFS_RESTORE_VOLUME_H

#include <stdint.h>

enum { APFS_RESTORE_BLOCK_SIZE = 4096 };

/* Supply one physical block relative to the Apple_APFS partition.
 * Return 1 only when all 4096 bytes have been read. */
typedef int (*apfs_restore_read)(void *context, uint64_t physical_block, uint8_t *out);

enum apfs_restore_status {
    APFS_RESTORE_OK,
    APFS_RESTORE_MISSING,
    APFS_RESTORE_CHECKSUM,
    APFS_RESTORE_FORMAT,
    APFS_RESTORE_UNSUPPORTED,
    APFS_RESTORE_NOT_FOUND
};

typedef struct {
    uint64_t blocks, xid, checkpoint_map, checkpoint, omap, tree;
    uint64_t volume_oid, volume_xid, volume_block, fs_flags, incompatible;
    uint32_t tree_types[3];
    char name[256];
    uint8_t superblock[APFS_RESTORE_BLOCK_SIZE];
} apfs_restore_volume;

/* Read the selected volume of a 21G101-style restore image. This path
 * handles a flat descriptor ring and a one-node, fixed-key physical OMAP.
 * The output is committed only after validating the selected APSB. */
enum apfs_restore_status apfs_restore_read_volume(apfs_restore_read read, void *context,
    uint32_t volume_index, apfs_restore_volume *out, uint64_t *last_block);

#endif
