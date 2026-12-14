#ifndef VM_SPTM_XNU_COLLECTION_H
#define VM_SPTM_XNU_COLLECTION_H

#include "sptm_io_ranges.h"

/* Provenance carried across bounded continuations. These are caller tags and
 * live entry SP/LR values captured at the actual 8880/8620 entries, never
 * replacement guest registers or stack bytes. Each actor retains its own.
 * outer_active identifies the PACIBSP/RETAB frame; child_active identifies
 * the BTI/plain-RET leaf frame entered by the actual BL at A8C8944. */
typedef struct {
    mapper_word outer_known_mask,outer_sp,outer_lr;
    mapper_word child_known_mask,child_sp,child_lr;
    unsigned outer_active,child_active;
} sptm_xnu_collection_context;

/* Fixed21G93 A8C8880..A8C8C00 and the same-frame leaf A8C8620..A8C887C.
 * runtime_base corresponds to linked FFFFFE0000000000. Profile8 execution
 * belongs to the provider: action17 PACIBSP and action18 RETAB consume LR as
 * operand and SP as *value; output is signed LR/actual return PC.
 * No image, nlist, guard, successful callee or hardware value is supplied.
 * Budget is checked before every instruction. Status6 is a checkpoint at
 * the current PC, missing=width=0, and steps counts retired instructions.
 * Failed actions/accesses and unsupported instructions do not retire.
 * The no-context entry captures provenance at canonical8880/8620; use the
 * context variant for continuations across checkpoints. Missing stack-tag
 * provenance stops status5/missing33/width0 before the dependent load/RET. */
int vm_sptm_xnu_collection_bounded_reference(const mapper_bus *,
    mapper_word runtime_base, mapper_word entry, const sptm_boot_allocate_state *,
    mapper_word step_limit, sptm_io_ranges_result *, sptm_boot_allocate_state *,
    mapper_word *steps);

int vm_sptm_xnu_collection_bounded_with_context_reference(const mapper_bus *,
    mapper_word runtime_base, mapper_word entry, const sptm_boot_allocate_state *,
    mapper_word step_limit, const sptm_xnu_collection_context *in_context,
    sptm_io_ranges_result *, sptm_boot_allocate_state *, mapper_word *steps,
    sptm_xnu_collection_context *out_context);

#endif
