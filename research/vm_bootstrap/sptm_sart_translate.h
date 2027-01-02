#ifndef VM_SPTM_SART_TRANSLATE_H
#define VM_SPTM_SART_TRANSLATE_H

#include "sptm_io_ranges.h"

/* T8132 target8E674 ordinary DT address conversion. Input X0=DT wrapper,
 * X1=child bus address, X2=nonzero extent, X30=real caller return PC.
 * Executes the two real72440 lookups (root then arm-io), three726A0
 * properties (root #address-cells/#size-cells,arm-io ranges), the24-byte range
 * search and signed return. Nested helpers use the caller's live Bus/SP.
 * No MMIO is performed. Link sptm_io_ranges.c and sptm_debug_header.c.
 *
 * Actions17/18 are real PACIBSP/RETAB: operand=LR,*value initially SP;
 * output=signed LR/authenticated target. Signed LR stays in output X30.
 * Return target and restored SP must match input; status0/returned1 denotes
 * this actual return, value=translated address. Failed nested helpers export
 * their exact partial state, pending call and ordered counters. Uncovered
 * diagnostics/other paths stop before their first uncovered instruction.
 * Status1/2=read/write,3=action,4=dependency/branch,5=unknown consumed GPR
 * (missing31=SP,32=NZCV). Raw callee saves retain their original known bits.
 */
int vm_sptm_sart_translate_reference(const mapper_bus *bus, mapper_word base,
    const sptm_boot_allocate_state *input, sptm_io_ranges_result *result,
    sptm_boot_allocate_state *out);

#endif
