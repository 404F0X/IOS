#ifndef VM_SPTM_NVME_SOURCE_INITIALIZE_H
#define VM_SPTM_NVME_SOURCE_INITIALIZE_H
#include "sptm_io_ranges.h"

/* Same live-CPU ANS source branch. Entry8E56C runs the existing real NVMe
 * registration/DT body to its actual first boundary. Entry785D0 runs the
 * no-carveout queue writer and actual8D674 child to pending87334 (0A,8,2).
 * Both entries retain the underlying API's full state, pending call and
 * counts; neither allocates queue pages, returns a formatter result or
 * supplies any DT/device input. All other entries stop explicitly. */
int vm_sptm_nvme_source_initialize_reference(const mapper_bus *, mapper_word base,
    mapper_word entry, const sptm_boot_allocate_state *, sptm_io_ranges_result *,
    sptm_boot_allocate_state *out);
#endif
