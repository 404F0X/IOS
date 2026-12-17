#ifndef APFS_DEVICE_H
#define APFS_DEVICE_H
#include "apfs_query.h"

/* Function ABI. Update X0, preserve X19..30 and caller SP on return. */
int apfs_device_context_reference(const mapper_bus *,mapper_word entry,
    mapper_word x[31],mapper_word *sp,const upl_context_free_cpu *,apfs_query_result *);
/* VNOP_IOCTL entry through the specfs block-device call, up to the first
 * instruction of the block driver. X0..4, SP and LR are live at that stop. */
int apfs_device_dispatch_reference(const mapper_bus *,mapper_word x[31],mapper_word *sp,
    const upl_context_free_cpu *,apfs_query_result *);
/* Caller side of the same specfs dispatch, after the driver has returned. */
int apfs_device_dispatch_return(const mapper_bus *,mapper_word x[31],mapper_word *sp,
    const upl_context_free_cpu *,apfs_query_result *);
int apfs_device_media_reference(const mapper_bus *,mapper_word x[31],mapper_word *sp,
    const upl_context_free_cpu *,apfs_query_result *);
int apfs_device_geometry_reference(const mapper_bus *,mapper_word x[31],mapper_word *sp,
    const upl_context_free_cpu *,apfs_query_result *);
#endif
