#ifndef VM_PMAP_BOOTSTRAP_VIRTUAL_H
#define VM_PMAP_BOOTSTRAP_VIRTUAL_H
#include "pmap_steal_mapping.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word bitmap_pa,bitmap_va,bitmap_bytes,virtual_start,virtual_end;
 unsigned status,returned,published;
} pmap_bootstrap_virtual_result;
/* Finite original post-call slice8141BE4..8141C88. This is an explicit
 * caller-owned mid-function ABI, not a service claiming814CA24 returned.
 * X19 is vstart, X23 kernel_pmap, X25 computed ASID bitmap bytes; SP/FP and
 * all raw GPR/Q/NZCV inputs belong to this caller. Active PAuth profile8.
 * Existing pmap_bootstrap/pmap_initialize interfaces are unchanged. */
int vm_pmap_bootstrap_virtual_reference(const mapper_bus*,mapper_word entry,
 const mapper_word x[31],mapper_word sp,mapper_word stop_pc,
 const mapper_word q[64],mapper_word nzcv,unsigned profile,
 service_table_invoke_fn,void*,pmap_bootstrap_virtual_result*,pmap_steal_mapping_state*);
#endif
