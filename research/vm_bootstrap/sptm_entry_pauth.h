#ifndef VM_SPTM_ENTRY_PAUTH_H
#define VM_SPTM_ENTRY_PAUTH_H
#include "sptm_entry_control.h"

typedef struct {
    mapper_word x[31], defined_mask, sp, nzcv;
} sptm_entry_pauth_input;

typedef struct {
    /* Same field order as the existing control result through status. */
    mapper_word x[31], defined_mask, sp, pc, nzcv;
    mapper_word stop, missing, width, reads, writes, actions;
    mapper_word failed_kind, failed_operand;
    unsigned status;
    service_table_call pending;
    unsigned waiting, reached_mmu;
} sptm_entry_pauth_result;

/* Physical linked6B610..6B748, before the SCTLR write. Input Frame must come
 * from a producer in this Bus (or an explicitly named raw function ABI).
 * Actions11/12/13 have the existing control contract. APSTS0 executes one
 * polling iteration and returns waiting=1 at610. Warm6B6D4 retains its actual
 * pending callee6B7AC. No MMU, PAC authentication or vendor hardware success
 * is supplied by this function. */
int vm_sptm_entry_pauth_reference(const mapper_bus *, mapper_word load,
    const sptm_entry_pauth_input *, sptm_entry_pauth_result *);
#endif
