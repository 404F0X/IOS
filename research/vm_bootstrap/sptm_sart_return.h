#ifndef VM_SPTM_SART_RETURN_H
#define VM_SPTM_SART_RETURN_H

#include "sptm_io_ranges.h"

/* Actual7A728..7A774 first SART callback tail. Input is the live frame after
 * the real8D8F8 return, X0=returned mapping VA, X22=the live global page.
 * saved_known_mask is the known mask at the first7A5A8 callback entry,
 * before that callback overwrites X19..24/FP. It describes the raw spills
 * at [SP+40..7F]; it must not be taken from this tail's input known mask.
 * The preceding BLRAA/PACIBSP produced a known signed LR; saved_known_mask
 * must include bit30. Saved values are read from this actor's actual stack.
 *
 * Publishes record+118, checks version1..3, selects the table address
 * base+FB88+(version-1)*28, clears the16-bit record+130, sets W0=0,
 * restores the real outer frame and authenticates its existing signed LR.
 * Action18: operand=signed LR,*value initially restored SP, output=actual
 * authenticated PC. Only base+8E570 is accepted; that instruction is not run.
 * Status0/returned1=actual return;1/2=read/write;3=action;4=uncovered branch
 * or wrong return;5=unknown consumed register(missing31=SP,32=NZCV).
 * All successful ordered accesses and attempted architecture actions count.
 */
int vm_sptm_sart_return_reference(const mapper_bus *bus, mapper_word base,
    const sptm_boot_allocate_state *input, mapper_word saved_known_mask,
    sptm_io_ranges_result *result, sptm_boot_allocate_state *out);

#endif
