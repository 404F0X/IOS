#ifndef VM_PMAP_BOOTSTRAP_KERNEL_H
#define VM_PMAP_BOOTSTRAP_KERNEL_H
#include "pmap_bootstrap_lock_group.h"
typedef struct {
    service_table_call pending;
    mapper_word value, stop, missing, width, reads, writes, actions;
    mapper_word q_known_mask, kernel_pmap, root_va, root_pa, attribute, num_asids, bitmap_bytes,
        mem_size, pv_bytes;
    unsigned status, returned, data_call_entered, pv_call_entered;
} pmap_bootstrap_kernel_result;
/* Same active pmap continuation8141B10. Real kernel_pmap stores, actual
 * data-bootstrap prologue and PV-target helper precede the first unsupported
 * active SecureDTLookupEntry call. No opaque-profile helper or returned
 * success service is admitted. Complete source-backed CPU state is exported. */
int vm_pmap_bootstrap_kernel_reference(const mapper_bus *, mapper_word entry,
                                       const pmap_steal_mapping_state *, mapper_word q_known_mask,
                                       pmap_bootstrap_kernel_result *, pmap_steal_mapping_state *);
#endif
