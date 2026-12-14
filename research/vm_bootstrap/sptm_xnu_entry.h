#ifndef VM_SPTM_XNU_ENTRY_H
#define VM_SPTM_XNU_ENTRY_H
#include "sptm_io_ranges.h"
/* runtime_base = retained GEXIT PC - original XNU offset0xA8C4000.
 * entry is that retained PC, not a selected function-ABI entry. Action13
 * executes explicitly admitted actual system-register words. Missing vendor
 * context remains a strict action failure at its original instruction. */
int vm_sptm_xnu_entry_reference(const mapper_bus *, mapper_word runtime_base,
 mapper_word entry, const sptm_boot_allocate_state *, sptm_io_ranges_result *,
 sptm_boot_allocate_state *);
typedef struct {
 mapper_word sp[2],pstate;
 unsigned known_mask;
} sptm_xnu_entry_sp_banks;
/* A8C4048 cold-entry continuation. Unknown unselected SP carriers are never
 * consumed. Each MOV SP establishes its selected bank's value and known bit.
 * Action13 executes actual SPSel after the caller's explicit backend refresh.
 * BL A8C4070 executes logically and exposes the real rebase callee as pending. */
int vm_sptm_xnu_entry_cold_reference(const mapper_bus *,mapper_word runtime_base,
 mapper_word entry,const sptm_boot_allocate_state *,const sptm_xnu_entry_sp_banks *,
 sptm_io_ranges_result *,sptm_boot_allocate_state *,sptm_xnu_entry_sp_banks *);
#endif
