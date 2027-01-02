#ifndef VFS_UBC_SETSIZE_H
#define VFS_UBC_SETSIZE_H
#include "../ane_ap_notify/mmu_runtime_service_table.h"

typedef struct {
    service_table_call pending;
    mapper_word value, stop, missing, width, reads, writes, actions;
    unsigned status, returned;
} ubc_setsize_result;

/* 21G93 84AF69C wrapper -> 84AF298, flags=0. Profile 7 uses private
 * software call frames and canonical pointers. Regular-file growth/equality
 * runs the actual UBC accesses and the 81AD4D0 no-listener notification.
 * Shrink and listener-present paths stop at their first unsupported PC,
 * retaining the preceding UBC size write. Value is the wrapper's boolean. */
int ubc_setsize_reference(const mapper_bus *, mapper_word vnode,
    mapper_word size, mapper_word return_pc, unsigned profile,
    ubc_setsize_result *);
#endif
