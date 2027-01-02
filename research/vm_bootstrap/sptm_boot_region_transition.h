#ifndef VM_SPTM_BOOT_REGION_TRANSITION_H
#define VM_SPTM_BOOT_REGION_TRANSITION_H
#include "sptm_io_ranges.h"

typedef int (*sptm_boot_region_service_fn)(const mapper_bus *, mapper_word base,
    const sptm_boot_allocate_state *, sptm_io_ranges_result *,
    sptm_boot_allocate_state *);

/* Fixed T8132 words:729F8..72A18 and884C8..88614. Entry is729F8 or884C8.
 * The729F8 prefix executes its real BL and the complete884C8 wrapper;
 * after the retype service returns it stops before uncovered72A1C with
 * status4, returned=0 and an empty pending call. Standalone884C8 returns
 * through the retype service to its actual incoming LR, returned=1.
 * strcmp_service is actual6DC94; retype_service is actual87B68. Services
 * must execute this actor's state/RAM and return via actual X30, or supply
 * their deepest strict result/state. NULL preserves the real BL/tail B.
 * No service is invoked for diagnostics; their real BL retires as pending.
 * Action17 PACIBSP,22 AUTIBSP: operand=LR, initial *out=SP, returned value
 * is signed/authenticated LR. Both use the original instruction PC.
 * Spill raw values are written even when unknown; restored tags come only
 * from this invocation's own884C8 prologue. No vector state is consumed.
 */
int vm_sptm_boot_region_transition_reference(const mapper_bus *,mapper_word base,
    mapper_word entry,const sptm_boot_allocate_state *,
    sptm_boot_region_service_fn strcmp_service,
    sptm_boot_region_service_fn retype_service,
    sptm_io_ranges_result *,sptm_boot_allocate_state *);
#endif
