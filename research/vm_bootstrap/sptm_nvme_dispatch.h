#ifndef VM_SPTM_NVME_DISPATCH_H
#define VM_SPTM_NVME_DISPATCH_H
#include "sptm_io_ranges.h"

/* Actual NVMe callback return8E570 through owner RETAB8E5FC to8A408.
 * saved_known_mask is captured at this actor's actual owner PACIBSP8E4C0;
 * BL8A404 produced LR8A408. Uses the shared owner-tail actions12/17/18,
 * PACIZA21 and XPACI24; no runtime-handler or hardware calls are executed. */
int vm_sptm_nvme_dispatch_reference(const mapper_bus *, mapper_word base,
    const sptm_boot_allocate_state *, mapper_word saved_known_mask,
    sptm_io_ranges_result *, sptm_boot_allocate_state *out);

/* Actual main8A408: look up /chosen and gpu-iouat using the existing live
 * 72440/726A0 state APIs. Execute the next owner BL, retain its real LR and
 * arguments, and stop BEFORE8E4C0. A missing DT wrapper or/chosen node,
 * or wrong-sized gpu-iouat property, runs the real diagnostic setup to
 * pending94A84. Other uncovered branches keep their actual PC.
 * Status4 with pending.target8E4C0 is an unexecuted owner call;
 * status1/2/3/5 retains the child memory/action/unknown-register boundary.
 * Link nvme_dispatch,sart_dispatch,io_ranges,debug_header. */
int vm_sptm_nvme_next_owner_reference(const mapper_bus *, mapper_word base,
    const sptm_boot_allocate_state *, sptm_io_ranges_result *,
    sptm_boot_allocate_state *out);
#endif
