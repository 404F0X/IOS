#ifndef APFS_DEVICE_LIMITS_H
#define APFS_DEVICE_LIMITS_H
#include "apfs_device.h"

/* Ordinary VNOP_IOCTL function ABI for the three read-only queries used by
 * the third APFS callback. X0..4 supply vnode, command, data, flags, context. */
int apfs_device_limits_query_reference(const mapper_bus *,mapper_word x[31],mapper_word *sp,
    const upl_context_free_cpu *,apfs_query_result *);

/* Resume the APFS caller after the property query. Stop at the first
 * allocation entry, or at the read-only path after both allocation branches. */
int apfs_device_limits_publish(const mapper_bus *,mapper_word entry,
    mapper_word x[31],mapper_word *sp,mapper_word q[64],unsigned *nzcv,
    mapper_word end,apfs_query_result *);

#define APFS_DEVICE_LIMITS_ENTRY UINT64_C(0xfffffe000a6fa798)
#define APFS_DEVICE_LIMITS_FRAME_OFFSET 0xc0
#endif
