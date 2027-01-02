#ifndef VM_SPTM_GUARDED_ENTRY_H
#define VM_SPTM_GUARDED_ENTRY_H
#include "sptm_boot_allocate.h"

typedef struct { mapper_word pc, sp, pstate; } sptm_gxf_transition;
/* Explicit vendor-instruction backend. Receives this actor's actual input,
 * supplies only PC/SP/PSTATE and preserves all standard GPRs and roots. */
typedef int (*sptm_genter_fn)(void *, mapper_word pc, mapper_word word,
    const sptm_gxf_transition *, sptm_gxf_transition *);

/* Actual GENTER6B8AC then guarded entry6B838..6B880, or entry6B838.
 * Architectural callbacks: kind13 MSR operand=value, kind11 barriers/IC raw,
 * kind14 TLBI raw. For immediate SPSel MSR, callback output is selected SP.
 * The GENTER backend explicitly owns frame projection; unknown => status3.
 * pstate is in/out for ordinary SPSel/PAN effects. No MMU bank is supplied.
 */
int vm_sptm_guarded_entry_state_at_reference(const mapper_bus *, mapper_word base,
    mapper_word entry, const sptm_boot_allocate_state *, mapper_word *pstate,
    sptm_genter_fn, void *, sptm_boot_allocate_result *, sptm_boot_allocate_state *);
#endif
