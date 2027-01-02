#ifndef VM_SPTM_DEBUG_PUBLICATION_H
#define VM_SPTM_DEBUG_PUBLICATION_H

#include "sptm_boot_allocate.h"

/* Explicit constructor-fragment ABI, 75E6C..75E78 on current physical RAM.
 * X9 is the caller's Args pointer. This is separate from the paused main. */
int vm_sptm_debug_publication(const mapper_bus *, mapper_word base,
    mapper_word entry, const sptm_boot_allocate_state *input,
    sptm_boot_allocate_result *, sptm_boot_allocate_state *output);

#endif
