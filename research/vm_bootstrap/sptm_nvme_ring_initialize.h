#ifndef VM_SPTM_NVME_RING_INITIALIZE_H
#define VM_SPTM_NVME_RING_INITIALIZE_H
#include "sptm_io_ranges.h"

/* The real second NVMe queue request at87334(0A,1,2). Executes the existing
 * single-page allocator, actual8D6CC owner/VA return to78710, buffer address
 * publication, stack-guard comparison and actual78770 RETAB to8E570.
 * The owner consumer at8E570 is not entered; NVMe init has really returned.
 *
 * queue_saved_known_mask comes from this actor's second8D674 entry captured
 * in queue-publish/C-v2/queue-call-entry-tags.json. nvme_saved_known_mask
 * describes the original78338 entry before its six saved pairs; real BLRAA
 * produced known LR. All register values are restored from this actor's RAM.
 * Architectural actions and strict status follow the linked allocator and
 * owner APIs. Successful return has status0,returned1,value0,stop=base+8E570.
 * No NVMe MMIO or hardware return value is introduced.
 * Link ring_initialize,io_owner_publish,cpu_page_allocate,boot_allocate,
 * boot_restrict,permissions_tlb,page_permissions,tlb_dispatch modules.
 */
int vm_sptm_nvme_ring_initialize_reference(const mapper_bus *, mapper_word base,
    const sptm_boot_allocate_state *, mapper_word queue_saved_known_mask,
    mapper_word nvme_saved_known_mask, sptm_io_ranges_result *,
    sptm_boot_allocate_state *out);
#endif
