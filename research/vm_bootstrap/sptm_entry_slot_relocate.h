#ifndef VM_SPTM_ENTRY_SLOT_RELOCATE_H
#define VM_SPTM_ENTRY_SLOT_RELOCATE_H
#include "sptm_boot_allocate.h"

typedef struct {
    mapper_word stop, missing, width, reads, writes, converted;
    unsigned status;
} sptm_entry_slot_relocate_result;

/* Actual main893D0 through the eight publication stores before BL72924.
 * status0: boundary896A8, BL not executed; 1/2: failed Bus read/write;
 * status3: actual failed-lookup BL8D558, not executed (missing=its word);
 * status4: invalid entry/input or unknown required state (missing=GPR index,
 *          31 for SP, 32 for NZCV; width=0).
 * All addresses are the actual mapped VAs. LDAPR uses the caller's ordinary
 * read callback in its explicitly supplied synchronous software RAM domain.
 * No architecture action, helper call, completed mapping or input is supplied.
 * out retains the exact intermediate GPRs/known mask/SP/NZCV at a strict stop.
 * converted counts computed addresses, including one whose store may fail.
 * Every successful read/write counts once, with its original PC and width.
 * The bit8 regions path and the bit8-clear affine path are implemented;
 * a zero/exhausted regions inventory retains the actual panic-call boundary.
 */
int vm_sptm_entry_slot_relocate_reference(const mapper_bus *, mapper_word base, mapper_word entry,
                                          const sptm_boot_allocate_state *,
                                          sptm_entry_slot_relocate_result *,
                                          sptm_boot_allocate_state *);
#endif
