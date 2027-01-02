#ifndef VM_SPTM_POST_GUARD_H
#define VM_SPTM_POST_GUARD_H

#include "sptm_boot_allocate.h"

typedef sptm_boot_allocate_state sptm_post_guard_state;
typedef sptm_boot_allocate_result sptm_post_guard_result;

enum {
    SPTM_POST_GUARD_BARRIER = 11,
    SPTM_POST_GUARD_MRS = 12,
    SPTM_POST_GUARD_MSR = 13,
    SPTM_POST_GUARD_TLBI = 14,
    SPTM_POST_GUARD_SIGN = 17,
    SPTM_POST_GUARD_AUTHENTICATE = 18
};

/* Actual main74FA4 ->75300 ->6B8B0 ->74FAC ->768B4 ->74FB8.
 * The only admitted initial entry is base+74FA4. boundary=0 ends BEFORE
 * 74FB8's BootArgs LDP; a nonzero boundary stops before the matching PC.
 * Both normal CTRR/CTXR paths and their actual diagnostic wrappers are
 * present. A diagnostic finally stops at the real unimplemented947D4.
 * returned remains zero: this scope has not returned from the outer main.
 *
 * Caller provides its own current RAM, root, stack and architecture bank.
 * LDAPR reads use the Bus's explicit synchronous single-PE RAM contract.
 * All MRS (including an XZR destination) require action12(word)->value;
 * MSR uses action13(actual value); barrier11/TLBI14 use the raw word.
 * PACIBSP17 and AUTIBSP18 use operand=LR, *out initially=actual SP;
 * success supplies the signed/authenticated LR in *out. Other actions
 * initialize *out=0. actions counts attempts, reads/writes count success.
 * Register identity, maintenance type and PAuth opcode are selected by PC.
 * No native register effect, successful maintenance or PAuth is assumed.
 *
 * status: 0 boundary; 1 read; 2 write; 3 action (missing=raw word);
 * 4 unsupported/callee boundary; 5 consumed unknown CPU input (missing=
 * register number, 31=SP, 32=NZCV). width is 8 for a GPR/SP, 4 for NZCV.
 * Opaque saved-register carriers may be stored without becoming known;
 * their original known bits are restored by the matching real LDPs.
 * Raw unconsumed registers and flags are preserved at every strict stop.
 *
 * Target inventory (end exclusive), relative to current image base:
 * [74FA4,74FB8), [75300,75A84), [6B8B0,6B8E4), [768B4,76984),
 * [94A84,94AA4). Source: sptm.t8132.release.im4p.payload; the existing
 * counter_setup_words/gxf_control_words/post_counter_words tables supply
 * the same finite firmware words, independently checked against payload.
 * Link this C source alone; no older standalone RAM fixture is required.
 */
int vm_sptm_post_guard_state_at_reference(
    const mapper_bus *bus, mapper_word image_base, mapper_word entry,
    const sptm_post_guard_state *input, mapper_word boundary,
    sptm_post_guard_result *result, sptm_post_guard_state *output);

/* Resume before nXS (7534C), TPIDR publication (75354), or the first
 * per-core/cluster control read (75508/75634). These entries share the
 * live prologue frame. saved_known_mask describes the four real
 * 75308/7530C save slots using architectural register bits20,19,29,30.
 * The caller derives bits20/19/29 from its own original74FA4 input mask;
 * bit30 describes the LR actually produced by BL74FA8/PACIBSP75300 (known
 * when that prefix completed). No saved value is supplied by this API:
 * LDP75768/7576C still read the caller's current Bus stack at their real PCs.
 * boundary/action/status/counting semantics match the original API above.
 */
int vm_sptm_post_guard_resume_state_at_reference(
    const mapper_bus *bus, mapper_word image_base, mapper_word entry,
    const sptm_post_guard_state *input, mapper_word saved_known_mask,
    mapper_word boundary, sptm_post_guard_result *result,
    sptm_post_guard_state *output);

#endif
