#ifndef VM_SPTM_FIXUPS_COMPLETE_H
#define VM_SPTM_FIXUPS_COMPLETE_H
#include "sptm_io_ranges.h"

/* Fixed SPTM GXF entry603F8 and ordinary imm0 save prefix6088C..608EC.
 * Entry must come from the caller's actual source-returned GENTER frame.
 * The GPR-only State stops before608F0 STP D8,D9: SIMD is not fabricated.
 * Also covers handler76248..76280, entered only after the real dispatcher
 * has authenticated its table pointer. No dispatcher/GENTER frame is made.
 * Action12: operand=actual MRS word, output=*value.
 * Action13: operand=actual MSR value (PAN=0), bound PC identifies the word.
 * Action17 PACIBSP: operand=LR, *value=SP in/signed LR out.
 * All fields, stack bytes and register inputs use the own live Bus/state.
 * Budget0 retires nothing; status6 stops at the actual next PC with
 * missing=width=0. Failed/unsupported instructions do not count as retired.
 * Handler BL76280 retires, records pending884C8/LR76284, then stops status4.
 * No callee or successful return is supplied. */
int vm_sptm_fixups_complete_bounded_reference(const mapper_bus *, mapper_word base,
    mapper_word entry, const sptm_boot_allocate_state *, mapper_word step_limit,
    sptm_io_ranges_result *, sptm_boot_allocate_state *, mapper_word *steps);

/* The own retained low64 lanes: d[0] is D8, d[7] is D15; known_mask bits0..7
 * describe those lanes individually. SIMD is read-only in this component. */
typedef struct {
    mapper_word d[8];
    mapper_word known_mask;
} sptm_fixups_simd_state;

/* Additive continuation through608F0..60938. The existing GPR-only API still
 * stops status4 before608F0. This API consumes actual own D8..D15 low64 values;
 * NULL simd or an unknown consumed lane stops at the actual STP with status5,
 * missing=32+architectural D register number (40..47), width8. Both STP lanes
 * are checked before either write. No zero lane or saved SIMD is fabricated.
 * MRS60908/60910/60918 use action12 with the actual raw MRS word as operand.
 * The actual60938 tail B retires and stops at8EE70, status4/returned0; X30 is
 * produced by ADR60934, not by an invented callee. Budget semantics match
 * the existing API, including zero-budget checkpoint status6. */
int vm_sptm_fixups_complete_with_simd_reference(const mapper_bus *, mapper_word base,
    mapper_word entry, const sptm_boot_allocate_state *, const sptm_fixups_simd_state *,
    mapper_word step_limit, sptm_io_ranges_result *, sptm_boot_allocate_state *,
    mapper_word *steps);
#endif
