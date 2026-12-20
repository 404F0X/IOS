#ifndef APFS_NX_HEADER_H
#define APFS_NX_HEADER_H
#include "apfs_device.h"

/* Ordinary container superblock consumer, KC A70EBC0..A70EE64, and its
 * address-range helper A70EAE8..A70EBBC. Entry X0=NXSB, W1=available bytes,
 * W2=mode. The caller's SP, saved registers and LR remain real Bus storage.
 *
 * Stop at A70E9F8 to execute the separate APFS object checksum function.
 * Resume its actual success frame at A70EC2C; no checksum return is supplied
 * here. Valid fields return to the original LR with W0=0. A short buffer or
 * wrong magic returns 22 or 79. Field errors reach logging at A70EE10 with
 * W8=216 (unsupported incompatible flags) or 249 (ordinary field errors).
 * A70EE10 is an explicit boundary; logging is not implemented by this unit.
 *
 * q holds two little-endian uint64_t words per SIMD register. nzcv uses its
 * low four bits. Missing reads/writes stop at the strict Bus boundary.
 * The generated scalar cases depend only on KC instructions.
 */
int apfs_nx_header_reference(const mapper_bus *,mapper_word entry,
    mapper_word x[31],mapper_word *sp,mapper_word q[64],unsigned *nzcv,
    mapper_word end,apfs_query_result *);
#endif
