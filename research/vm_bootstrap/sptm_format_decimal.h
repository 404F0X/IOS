#ifndef VM_SPTM_FORMAT_DECIMAL_H
#define VM_SPTM_FORMAT_DECIMAL_H
#include "sptm_io_ranges.h"

/* Actual6CEF0 checked formatter ->6CED4 ->6C1A4, including the ordinary
 * signed decimal and ordinary unbounded%s branches,6C840 byte sink and
 * decimal/string/padding/copy frames. Supports the original register names
 * "%s-reg-offset", "%s-reg-mask" and "%s-reg-value" without host formatting.
 * Entry arguments are X0=buffer,X1=capacity,X2=flag,X3=object size,
 * X4=format,X5=va_list; execution starts on the actual caller's live SP/LR.
 * Known register tags survive typed private spills. SIMD字表 loads/stores
 * retain their actual two64-bit ordered Bus beats; no Q bank is exported.
 * String length uses actual6DC9C->6C100 SIMD scan with privateQ0/Q1/Q2
 * states, original mask tables, UMINV/CMHI/ORR and genuine PACIBSP/RETAB.
 * Uses the existing real6DC28 memmove C body for forward copies<64 bytes.
 * Actions17/18 are genuine PACIBSP/RETAB with operand=LR, initial*out=SP.
 * Other formats/paths stop at their first unimplemented original PC.
 * Status1/2=memory,3=architecture/BRK,4=unsupported/pending,5=unknown input.
 * Link sptm_format_decimal.c and sptm_main_bootargs.c.
 */
int vm_sptm_format_decimal_reference(const mapper_bus *, mapper_word base,
    const sptm_boot_allocate_state *, sptm_io_ranges_result *,
    sptm_boot_allocate_state *out);
#endif
