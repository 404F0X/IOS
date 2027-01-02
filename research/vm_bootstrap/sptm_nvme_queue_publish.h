#ifndef VM_SPTM_NVME_QUEUE_PUBLISH_H
#define VM_SPTM_NVME_QUEUE_PUBLISH_H
#include "sptm_io_ranges.h"

/* Resume actual8D6CC after the eight-page NVMe queue allocation. The
 * historical saved_known_mask is from this actor's8D674 call-entry tags,
 * produced by nvme/resume/C-v1/queue-call-entry-tags.json. Values are read
 * exclusively from this actor's live saved stack and metadata/range tables.
 * The existing pages-return API marks all eight owners, resolves the VA
 * and authenticates the original78654 return. This component then executes
 * ordinary87A74 VA->PA, publishes queue PA/VA, and calls the existing
 * real8D8F8 mapper. A new mapping remains pending at its real8829C call.
 * If both mappings exist, software initialization continues to the next
 * actual8D674->87334 allocation request. No MMIO/allocator result is supplied.
 * SIMD all-ones stores have exact scalar memory semantics; no Q bank exported.
 * Actions/strict status match existing owner/map APIs. Link queue_publish,
 * io_owner_publish,io_owner,sart_map,qsort modules.
 */
int vm_sptm_nvme_queue_publish_reference(const mapper_bus *, mapper_word base,
    const sptm_boot_allocate_state *, mapper_word saved_known_mask,
    sptm_io_ranges_result *, sptm_boot_allocate_state *out);
#endif
