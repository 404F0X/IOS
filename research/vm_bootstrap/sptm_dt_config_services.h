#ifndef VM_SPTM_DT_CONFIG_SERVICES_H
#define VM_SPTM_DT_CONFIG_SERVICES_H

#include "sptm_io_ranges.h"

/* Checked copy at 6DC30. The existing forward memmove implementation
 * loads its own vector data. The caller state carries GPRs and flags. */
int vm_sptm_dt_copy_reference(const mapper_bus *, mapper_word,
    const sptm_boot_allocate_state *, sptm_io_ranges_result *,
    sptm_boot_allocate_state *);

/* Parse the caller's published device tree using the original lookup,
 * property, checked copy, record and name-formatting implementations. */
int vm_sptm_dt_config_reference(const mapper_bus *, mapper_word,
    const sptm_boot_allocate_state *, sptm_io_ranges_result *,
    sptm_boot_allocate_state *);

#endif
