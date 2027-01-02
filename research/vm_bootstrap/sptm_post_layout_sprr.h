#ifndef VM_SPTM_POST_LAYOUT_SPRR_H
#define VM_SPTM_POST_LAYOUT_SPRR_H

#include "sptm_boot_allocate.h"

typedef sptm_boot_allocate_result sptm_post_layout_sprr_result;

enum {
    SPTM_POST_LAYOUT_SPRR_BARRIER = 11,
    SPTM_POST_LAYOUT_SPRR_MRS = 12,
    SPTM_POST_LAYOUT_SPRR_MSR = 13,
    SPTM_POST_LAYOUT_SPRR_TLBI = 14
};

/* Ordinary post-layout call at base+74F90, or its actual callee 6B7AC.
 * The caller entry executes BL and publishes X30=base+74F94. The callee
 * executes the four initial MOVKs even when incoming X0 is unknown: their
 * combined output is fully defined as 1. Untouched state is copied exactly.
 * No RAM or stack accesses occur, so unknown SP is preserved and accepted.
 *
 * boundary=0 runs through the real RET; otherwise stop BEFORE the matching
 * instruction, with status=0/returned=0. Only the two entry PCs above are
 * accepted. Partial-MOVK boundaries retain a conservative unknown X0 bit
 * until all its bits have been produced. On an actual RET, returned=1 and
 * stop is the known, actual X30; the enclosing main frame stays active.
 *
 * action ABI: MRS(12) operand=raw word, *out=read value; MSR(13)
 * operand=actual X0 value; TLBI(14) and barriers(11) operand=raw word.
 * All callbacks start with *out=0. Every action must explicitly succeed;
 * actions counts attempted callbacks, including the strict failing action.
 * PCs identify the exact MSR register or barrier/TLBI variant.
 *
 * status 3: missing action, stop=instruction PC, missing=raw word, width=0.
 * status 4: unsupported entry, or the actual nonprogressing B.NE at 6B7E4
 *           after a PERM_EL1 value unequal to 2020A52A302AFAF5.
 * status 5: consumed unknown GPR, missing=register index, width=8.
 * Failed actions and loop stops preserve the complete current state.
 */
int vm_sptm_post_layout_sprr_state_at_reference(
    const mapper_bus *bus, mapper_word image_base, mapper_word entry,
    const sptm_boot_allocate_state *input, mapper_word boundary,
    sptm_post_layout_sprr_result *result, sptm_boot_allocate_state *output);

#endif
