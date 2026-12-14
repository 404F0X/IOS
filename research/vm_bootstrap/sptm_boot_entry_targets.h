#ifndef VM_SPTM_BOOT_ENTRY_TARGETS_H
#define VM_SPTM_BOOT_ENTRY_TARGETS_H
#include "sptm_io_ranges.h"

/* Actual75088..750D8, ending at750DC. The only selected ABI input is PC;
 * source DT, globals, CPU, stack and keys remain the actor's own state.
 * required_lookup is compatible with vm_sptm_boot_args_state_reference:
 * actual entry72858 and actual BL return boundary are supplied separately.
 * physical_resolver is compatible with vm_sptm_physical_record_va_reference.
 * Missing callbacks retain the real call/tail-branch and pending arguments.
 */
typedef int (*sptm_boot_entry_lookup_fn)(const mapper_bus *,mapper_word base,
    mapper_word entry,const sptm_boot_allocate_state *,mapper_word boundary,
    sptm_io_ranges_result *,sptm_boot_allocate_state *);
typedef int (*sptm_boot_entry_physical_fn)(const mapper_bus *,mapper_word base,
    const sptm_boot_allocate_state *,sptm_io_ranges_result *,sptm_boot_allocate_state *);
int vm_sptm_boot_entry_targets_reference(const mapper_bus *,mapper_word base,
    const sptm_boot_allocate_state *,sptm_boot_entry_lookup_fn,
    sptm_boot_entry_physical_fn,sptm_io_ranges_result *,sptm_boot_allocate_state *);
#endif
