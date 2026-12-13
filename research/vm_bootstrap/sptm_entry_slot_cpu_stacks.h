#ifndef VM_SPTM_ENTRY_SLOT_CPU_STACKS_H
#define VM_SPTM_ENTRY_SLOT_CPU_STACKS_H

#include "sptm_boot_allocate.h"

typedef struct {
    mapper_word stop, missing, width, reads, writes, actions;
    mapper_word allocations, rows, q0_zeroed;
    unsigned status, returned;
} sptm_cpu_stacks_result;

/* Resume at 896C0 or at the actual first allocator return, 89714.
 * Action 13 publishes TPIDR_EL2 from X24 to the software register bank.
 * A completed allocator zeroes Q0. The caller retains Q1 through Q31. */
int vm_sptm_cpu_stacks(const mapper_bus *bus, mapper_word base, mapper_word entry,
                       const sptm_boot_allocate_state *input, mapper_word end,
                       sptm_cpu_stacks_result *result, sptm_boot_allocate_state *out);

#endif
