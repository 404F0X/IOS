#ifndef VM_SPTM_ENTRY_MMU_H
#define VM_SPTM_ENTRY_MMU_H
#include "sptm_entry_pauth.h"

typedef sptm_entry_pauth_input sptm_entry_mmu_input;
typedef struct {
    mapper_word x[31], defined_mask, sp, pc, nzcv;
    mapper_word stop, missing, width, reads, writes, actions;
    mapper_word failed_kind, failed_operand;
    unsigned status;
    unsigned waiting, reached_main;
} sptm_entry_mmu_result;

/* Actual physical6B748..6B7A8. The same Bus must supply the produced PAuth
 * Frame and architecture bank. Standard MMU effects and vendor reads/writes
 * remain strict actions11/12/13; this function never guesses their values.
 * Success returns the computed high-VA LR without executing main. */
int vm_sptm_entry_mmu_reference(const mapper_bus *, mapper_word load,
    const sptm_entry_mmu_input *, sptm_entry_mmu_result *);
#endif
