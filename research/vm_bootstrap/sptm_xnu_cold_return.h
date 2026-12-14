#ifndef VM_SPTM_XNU_COLD_RETURN_H
#define VM_SPTM_XNU_COLD_RETURN_H

#include "sptm_io_ranges.h"

/* Partial-register provenance for a checkpoint inside the four MOVKs.
 * Unknown raw carriers may be preserved without promoting their known bits.
 * Each halfword becomes known only when actually overwritten. Values remain
 * in the actor's State; this context contains no replacement register value. */
typedef struct {
    mapper_word next_pc;
    unsigned x16_halfwords_known;
    unsigned active;
} sptm_xnu_cold_return_context;

/* Fixed21G93 start_cold successor A8C4074..A8C4084.
 * runtime_base corresponds to linked FFFFFE0000000000. The four actual MOVK
 * instructions form X16=15, the public FIXUPS_COMPLETE dispatch request.
 * At GENTER A8C4084 (raw00201420), stop status4/missing00201420/width0 BEFORE
 * retirement. pending.pc/target identify that instruction and return_pc is
 * its sequential4088; GENTER is not BL and LR is preserved. The complete
 * own frame is out State. No scalar Bus action is used to approximate the
 * missing world/frame transition; it belongs to the next source component.
 *
 * Budget is checked before EVERY instruction, including the boundary word:
 * limit0 retires zero words; limit4 checkpoints status6 at4084. A larger
 * limit exposes the strict GENTER dependency after exactly four retirements.
 * Missing accesses/actions/unsupported words never retire. This slice has
 * no RAM or Bus action, and leaves SP/NZCV untouched.
 *
 * The plain API accepts a canonical4074 start or an already-known X16.
 * To resume an unknown-tagged X16 between MOVKs, preserve the own context
 * returned by the context API. Missing/inconsistent provenance stops status5,
 * missing33/width0. No-context canonical entry initializes its halfword mask
 * from the actual State's X16 known bit. */
int vm_sptm_xnu_cold_return_bounded_reference(const mapper_bus *,
    mapper_word runtime_base, mapper_word entry, const sptm_boot_allocate_state *,
    mapper_word step_limit, sptm_io_ranges_result *, sptm_boot_allocate_state *,
    mapper_word *steps);

int vm_sptm_xnu_cold_return_bounded_with_context_reference(const mapper_bus *,
    mapper_word runtime_base, mapper_word entry, const sptm_boot_allocate_state *,
    mapper_word step_limit, const sptm_xnu_cold_return_context *in_context,
    sptm_io_ranges_result *, sptm_boot_allocate_state *, mapper_word *steps,
    sptm_xnu_cold_return_context *out_context);

#endif
