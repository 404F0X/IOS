#ifndef VM_SPTM_IO_NEXT_OWNER_H
#define VM_SPTM_IO_NEXT_OWNER_H
#include "sptm_io_ranges.h"

/* Actual main8A3F8..8A404, then the existing8E4C0 owner registration,
 * real87334 kind0A allocation and8D6CC publication. Stops BEFORE8E56C's
 * BLRAA with its actual signed X8 and X17=A51F. Descriptor base+5B670
 * is NVMe(count1,stride7C0); the bound chain's callback is base+78338.
 * No callback authentication, NVMe initialization or MMIO is performed.
 *
 * Input is this actor's actual8A3F8 caller frame/RAM. Actual BL8A404 writes
 * LR=base+8A408; all allocation state comes from linked existing functions.
 * Status0/returned0=callback instruction boundary, pending remains empty
 * because that BLRAA has not executed. value is the produced X0 owner VA.
 * Other status/missing/state fields retain the deepest real dependency.
 * Actions/strict known consumption are the existing owner/allocator APIs.
 * Link io_owner,io_owner_publish,cpu_page_allocate,boot_allocate,
 * boot_restrict,permissions_tlb,page_permissions,tlb_dispatch modules.
 */
int vm_sptm_io_next_owner_reference(const mapper_bus *, mapper_word base,
    const sptm_boot_allocate_state *, sptm_io_ranges_result *,
    sptm_boot_allocate_state *out);
#endif
