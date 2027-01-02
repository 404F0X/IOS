#ifndef VM_SPTM_NVME_INITIALIZE_H
#define VM_SPTM_NVME_INITIALIZE_H
#include "sptm_io_ranges.h"

/* Actual next-owner8E56C BLRAA through NVMe78338's ordinary DT prefix.
 * Uses the live signed X8, X17, SP, memory, owner context and caller frames.
 * BLRAA action23 must authenticate to base+78338 and writes LR=base+8E570.
 * Record8D7E0/8DD0C, lookup72440, property726A0 and translation8E674 use
 * their existing live-state C bodies on this same Bus.
 *
 * The normal template path stops at the real788A4 BL6CEF0, with pending
 * formatter arguments and signed78874 private frame. No formatter result,
 * hardware access or allocator result is supplied. Other uncovered paths
 * stop at their actual first instruction. MOVI Q0=0/paired stack stores are
 * represented as the exact four8-byte writes; this GPR API exports no Q bank.
 *
 * Actions23(target=X8,initial*out=X17),17/18(LR/SP) and nested actions are
 * the existing strict Bus contracts. Status1/2=read/write,3=action,
 * 4=pending dependency/uncovered path,5=unknown consumed GPR(31=SP,32=NZCV).
 * Link nvme_initialize,io_owner_first,io_ranges,debug_header,sart_translate.
 */
int vm_sptm_nvme_initialize_reference(const mapper_bus *, mapper_word base,
    const sptm_boot_allocate_state *, sptm_io_ranges_result *,
    sptm_boot_allocate_state *out);
#endif
