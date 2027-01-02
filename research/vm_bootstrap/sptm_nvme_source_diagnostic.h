#ifndef VM_SPTM_NVME_SOURCE_DIAGNOSTIC_H
#define VM_SPTM_NVME_SOURCE_DIAGNOSTIC_H
#include "sptm_io_ranges.h"

/* Current T8132 missing ans child: actual787BC..787D0, pending94A84.
 * Resume the caller's own live frame; this API changes no DT/device input. */
int vm_sptm_nvme_source_diagnostic_reference(const mapper_bus *, mapper_word base,
    mapper_word entry, const sptm_boot_allocate_state *, sptm_io_ranges_result *,
    sptm_boot_allocate_state *out);
#endif
