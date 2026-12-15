#ifndef VNODE_UBC_INITIALIZE_H
#define VNODE_UBC_INITIALIZE_H
#include "../ane_ap_notify/mmu_runtime_service_table.h"

/* Saved caller state across the three separate allocation boundaries.
 * stack is SP at 81A3FA0. The interior ABIs take raw storage in X0. */
typedef struct {
    mapper_word vnode, params, stack, filesize, ubc, pager, object, object_size;
} vnode_ubc_state;

typedef struct {
    service_table_call pending;
    mapper_word stop, missing, width, reads, writes, actions;
    unsigned status, ubc_returned;
} vnode_ubc_result;

/* Ordinary VREG path. Profile 7 is the serialized inactive-PAuth CPU ABI.
 * 81A3FA0 consumes X8, X21, X24. 84AED48, 84AED90 and 80EEF7C
 * consume the saved state and a separate caller-owned allocation.
 * Profile 15 executes zone-cache allocation for UBC, pager and object
 * on the same bus, continuing with each returned pointer.
 * 81A4014 resumes with the mount, slot, vnode, parameter and component-name
 * carriers. Use 81A4054 when finish_vreg already read the mount I/O flags. */
int vnode_ubc_initialize_reference(const mapper_bus *, mapper_word entry,
    const mapper_word registers[31], mapper_word sp, unsigned profile,
    vnode_ubc_state *, vnode_ubc_result *);
/* From vfs_context_current on the named VREG path. caller_pc is the
 * saved vnode_initialize LR. On success value receives the APFS return. */
int vnode_ubc_complete_reference(const mapper_bus *, const mapper_word registers[31],
    mapper_word caller_pc, unsigned profile, vnode_ubc_state *, mapper_word *value,
    vnode_ubc_result *);
#endif
