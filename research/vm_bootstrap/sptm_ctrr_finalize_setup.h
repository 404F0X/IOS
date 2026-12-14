#ifndef VM_SPTM_CTRR_FINALIZE_SETUP_H
#define VM_SPTM_CTRR_FINALIZE_SETUP_H
#include "sptm_boot_region_transition.h"

/* Fixed788B4 callee prefix. The complete function contains268 words and
 * further DT/property/copy callees. This bounded slice executes its own
 * prologue, initialized fast return, and first /chosen/lock-regs lookup.
 * Failed lookup executes the actual78C3C..78C50 diagnostic BL94A44.
 * Successful lookup stops BEFORE uncovered78904, status4/returned0.
 * NULL lookup retains real788F8 BL72440, LR788FC, actual arguments/SP.
 * A supplied lookup has vm_sptm_io_lookup_state_reference's state ABI.
 * It must execute on this Bus and return through its actual input LR/SP,
 * or retain its deepest strict result/state. No DT or sysreg is supplied.
 * Actions17 PACIBSP/18 RETAB: operand=LR, initial*out=SP. Spill raw values
 * and tags come from this actual invocation. Only real RETAB to incoming
 * LR sets status0/returned1; flags and all unmodified carriers persist.
 */
int vm_sptm_ctrr_finalize_setup_reference(const mapper_bus *,mapper_word base,
    const sptm_boot_allocate_state *,sptm_io_ranges_result *,
    sptm_boot_allocate_state *);
int vm_sptm_ctrr_finalize_setup_with_services_reference(const mapper_bus *,
    mapper_word base,const sptm_boot_allocate_state *,
    sptm_boot_region_service_fn lookup_service,sptm_io_ranges_result *,
    sptm_boot_allocate_state *);
#endif
