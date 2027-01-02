#ifndef VM_SPTM_SART_DISPATCH_H
#define VM_SPTM_SART_DISPATCH_H
#include "sptm_io_ranges.h"

/* Actual8E570 after the first SART callback through the two optional8ED24
 * dispatcher publications and the original owner RETAB at8E5FC. Stops at
 * real caller8A3F8 before its next descriptor setup. saved_known_mask is
 * from this actor's8E4C0 entry, before the owner overwrites its callee-saves.
 * The caller BL produced known LR, so that mask must include bit30.
 *
 * Actions17/18: PACIBSP/RETAB, operand=LR,initial*out=SP.
 * 12: MRS,operand=raw instruction,initial*out=0.
 * 21: PACIZA X16 at8E588/8E5B4,operand=X16,initial*out=0.
 * 24: XPACI X1 at8EDA4,operand=X1,initial*out=0,output=stripped X1.
 * Kind24 is local to this new component; existing SPTM bus kinds1..23
 * do not define it. Each callback must execute/validate its bound target word.
 * All table pointers/context bytes/phase values come from the live Bus.
 * Status0/returned1=actual8A3F8 return;1/2=read/write;3=action;
 * 4=uncovered actual branch/wrong return;5=unknown consumed GPR(31=SP,32=NZCV).
 */
int vm_sptm_sart_dispatch_reference(const mapper_bus *, mapper_word base,
    const sptm_boot_allocate_state *, mapper_word saved_known_mask,
    sptm_io_ranges_result *, sptm_boot_allocate_state *out);

/* Same live owner tail for another real caller. caller_return must come
 * from this actor's actual BL8E4C0, and saved_known_mask from that owner's
 * PACIBSP entry. The authenticated RETAB must equal caller_return. */
int vm_sptm_io_owner_dispatch_reference(const mapper_bus *, mapper_word base,
    const sptm_boot_allocate_state *, mapper_word caller_return,
    mapper_word saved_known_mask, sptm_io_ranges_result *,
    sptm_boot_allocate_state *out);
#endif
