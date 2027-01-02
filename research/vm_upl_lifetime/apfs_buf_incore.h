#ifndef APFS_BUF_INCORE_H
#define APFS_BUF_INCORE_H
#include "apfs_device.h"
/* Resume the actual buf_getblk frame at 8186D48. The software input has one
 * completed, idle BLK_META buffer on the hash and metadata free queue.
 * Storage is produced separately by real allocbuf(8182538), retaining the
 * KHEAP_VFS_BIO descriptor/stats and existing zone-page reverse mapping.
 * Native lookup, BL_BUSY/B_CACHE publication, bremfree_locked and mutex
 * release execute before the real return to A6F9C28. No buffer-return ABI
 * is supplied. The same scalar entry ABI executes the isolated allocbuf
 * producer. q contains two words per SIMD register; nzcv uses four bits. */
int apfs_buf_incore_reference(const mapper_bus *,mapper_word entry,
    mapper_word x[31],mapper_word *sp,mapper_word q[64],unsigned *nzcv,
    mapper_word end,apfs_query_result *);
#endif
