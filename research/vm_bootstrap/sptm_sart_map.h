#ifndef VM_SPTM_SART_MAP_H
#define VM_SPTM_SART_MAP_H

#include "sptm_io_ranges.h"

/* Actual8D8F8 entered with X0=physical address, X1=pages, X2=mode and
 * X30=real caller LR (normally7A728). Reads the caller's current phase,
 * 16B I/O summaries and sorted24B DT ranges, never a fixture table.
 * Phase bit11 clear uses the original8DB58 linear record scan. Matching
 * records must have exact start/pages, kind1A and compatible DT WIMG.
 * The actual6CF54 binary search signs/authenticates its real stack and
 * comparator pointer. Action23 MUST authenticate the pointer to86660
 * before the existing typed comparator is called on this same Bus.
 *
 * Actions:17 PACIBSP (operand LR,initial*out SP);18 RETAB (same inputs,
 * output PC);21 PACIA (operand X16,initial*out X17);23 BLRAA (operand X20,
 * initial*out X17,output PC);12 MRS (operand raw instruction,initial*out0).
 * All failures preserve deepest CPU/SP/known bits, prior writes and counts.
 * LDAPR uses the caller's explicit synchronous Normal-RAM Bus semantics.
 * Saved callee registers retain their original known bits across both
 * real stack frames. No SIMD instruction occurs in this implementation.
 *
 * status0:8DC1C really RETABed to input.x30, returned=1,value=VA.
 * status1/2 read/write;3 action;4 pending/unimplemented;5 consumed unknown
 * register (SP31/NZCV32). New mapping executes its actual record stores
 * then stops pending at BL8DBF4->8829C, LR8DBF8. Phase bit11 set stops
 * at8D994 with a pending branch (return_pc0; no fabricated BL/LR).
 * Diagnostics and BRK6D010 stop before their first unsupported word.
 * Link sptm_sart_map.c and sptm_qsort.c only.
 */
int vm_sptm_sart_map_reference(const mapper_bus *, mapper_word base,
    const sptm_boot_allocate_state *, sptm_io_ranges_result *,
    sptm_boot_allocate_state *);

#endif
