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
/* IOMediaBSDClient ordinary block-size/count queries, including the real
 * IOMedia::getSize accessor. Restores the actual driver frame on return. */
int apfs_device_media_reference(const mapper_bus *,mapper_word x[31],mapper_word *sp,
    const upl_context_free_cpu *,apfs_query_result *);
/* Resume the isWritable getter. The next VNOP_IOCTL has not run at A6FA344. */
int apfs_media_writable_reference(const mapper_bus *,mapper_word entry,
    mapper_word x[31],mapper_word *sp,mapper_word q[64],unsigned *nzcv,
    mapper_word end,apfs_query_result *);
/* Inline APFS initialization through the two logical block size stores. */
int apfs_device_geometry_reference(const mapper_bus *,mapper_word x[31],mapper_word *sp,
    const upl_context_free_cpu *,apfs_query_result *);
/* Continue at A6FA780; publish the default block-count callback at +0x510,
 * stopping at A6FA798 with the APFS caller frame still live. */
int apfs_device_count_reference(const mapper_bus *,mapper_word x[31],mapper_word *sp,
    const upl_context_free_cpu *,apfs_query_result *);
/* A6FA798 into the third default callback, retaining its real frame and
 * stopping at the first unavailable live IORegistry property input. */
int apfs_device_limits_reference(const mapper_bus *,mapper_word x[31],mapper_word *sp,
    const upl_context_free_cpu *,apfs_query_result *);
#endif
