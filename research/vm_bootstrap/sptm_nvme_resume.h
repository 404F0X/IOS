#ifndef VM_SPTM_NVME_RESUME_H
#define VM_SPTM_NVME_RESUME_H
#include "sptm_io_ranges.h"

/* Resume the actual78874 format wrapper at788A8 after6CEF0 returned.
 * saved_known_mask describes that wrapper's saved FP/LR, from historical
 * producers before7887C. It is not inferred from overwritten current GPRs.
 * For this normal path78358 produced FP and78570 produced the known LR.
 * The real signed LR remains in the actor's stack, consumed by action18.
 *
 * RETAB788B0 returns78574. The live726A0 query for region-id-55 is allowed
 * to return missing; ordinary queue fields and64 queue bytes are published.
 * Actual78650 BL8D674 then runs its existing real prefix through the
 * actual8D6C8 BL87334, preserving the eight-page kind0A request, private
 * signed frame and pending allocator ABI. No allocation/MMIO is performed.
 * A present region-id property or other uncovered branch stops explicitly.
 *
 * Status1/2=read/write,3=action,4=pending/branch,5=unknown consumed GPR
 * (31=SP,32=NZCV). Link nvme_resume,io_owner,io_ranges,debug_header.
 */
int vm_sptm_nvme_resume_reference(const mapper_bus *, mapper_word base,
    const sptm_boot_allocate_state *, mapper_word saved_known_mask,
    sptm_io_ranges_result *, sptm_boot_allocate_state *out);
/* Normal no-carveout-node branch at785D0. Consumes the live NVMe frame;
 * no formatter frame or synthetic return is created. */
int vm_sptm_nvme_queue_request_reference(const mapper_bus *, mapper_word base,
    const sptm_boot_allocate_state *, sptm_io_ranges_result *,
    sptm_boot_allocate_state *out);
#endif
