#ifndef APFS_DEVICE_LIMITS_H
#define APFS_DEVICE_LIMITS_H
#include "apfs_device.h"

/* Ordinary VNOP_IOCTL function ABI for the property queries.
 * X0..4 supply vnode, command, data, flags, context. */
int apfs_device_limits_query_reference(const mapper_bus *,mapper_word x[31],mapper_word *sp,
    const upl_context_free_cpu *,apfs_query_result *);

/* Resume the APFS caller after the property query. Stop at the first
 * allocation entry, or at the read-only path after both allocation branches. */
int apfs_device_limits_publish(const mapper_bus *,mapper_word entry,
    mapper_word x[31],mapper_word *sp,mapper_word q[64],unsigned *nzcv,
    mapper_word end,apfs_query_result *);

/* The optional property callback leaves its status in W0 and a 32-bit
 * result at SP+0x60. The caller always loads the result before selection. */
int apfs_device_property_publish(const mapper_bus *,mapper_word entry,
    mapper_word x[31],mapper_word *sp,mapper_word q[64],unsigned *nzcv,
    mapper_word end,apfs_query_result *);

/* Return the constructed device through the A7EB124 caller's stack slot.
 * Stop before the first block allocation or at the non-divisor branch. */
int apfs_device_constructor_return(const mapper_bus *,mapper_word entry,
    mapper_word x[31],mapper_word *sp,mapper_word q[64],unsigned *nzcv,
    mapper_word end,apfs_query_result *);

#define APFS_DEVICE_LIMITS_ENTRY UINT64_C(0xfffffe000a6fa798)
#define APFS_DEVICE_LIMITS_FRAME_OFFSET 0xc0
#endif
