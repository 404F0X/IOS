#ifndef VM_SPTM_GXF_SETUP_H
#define VM_SPTM_GXF_SETUP_H

#include "sptm_boot_allocate.h"

typedef sptm_boot_allocate_result sptm_gxf_setup_result;

/* Continue actual main at base+74F94, or its BL target base+6B884.
 * Performs real CPU-record address production, GXF_CONFIG/ABORT/ENTER
 * register writes and ISB, preserving all untouched/unknown state.
 * Mapper actions: MSR13 operand=actual X1; ISB11 operand=raw instruction.
 * Every action must explicitly succeed. Failed actions have status3,
 * stop=actual PC, missing=raw word. Unknown consumed GPR/SP has status5.
 * boundary=0 reaches the unimplemented GENTER at6B8AC; otherwise stop
 * before exactly matching PCs. GENTER remains status4 with the raw word
 * in missing and X0/X1/LR in pending; no guarded transition is assumed.
 */
int vm_sptm_gxf_setup_state_at_reference(
    const mapper_bus *bus, mapper_word image_base, mapper_word entry,
    const sptm_boot_allocate_state *input, mapper_word boundary,
    sptm_gxf_setup_result *result, sptm_boot_allocate_state *output);

#endif
