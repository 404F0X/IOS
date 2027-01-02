#ifndef SPTM_BOOT_LAYOUT_H
#define SPTM_BOOT_LAYOUT_H
#include "allocator.h"
/* A nonzero read/write callback result is returned unchanged, immediately.
 * stop_pc=0 distinguishes callback failure from a target dependency stop.
 * Earlier successful callback writes remain in the caller's backing memory. */
/* ABI at88770: BootArgs virtBase,physBase; a51a8 first_avail_phys;
 * BootArgs memSize. Descriptor input is published by actual883d4 first. */
int sptm_boot_layout_prefix(const struct alloc_services *,uint64_t base,
    uint64_t virtual_base,uint64_t physical_base,uint64_t first_available,
    uint64_t memory_size,struct alloc_result *);
/* Contiguous88f14..890a4: reserve actual page tables, commit region leaves,
 * merge/sort the physical-to-virtual rows, then publish MMU-active bit8.
 * Requires the pre-MMU state produced by the preceding function. */
int sptm_boot_layout_mapping(const struct alloc_services *,uint64_t base,
    struct alloc_result *);
#endif
