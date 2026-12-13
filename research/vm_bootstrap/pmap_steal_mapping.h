#ifndef VM_PMAP_STEAL_MAPPING_H
#define VM_PMAP_STEAL_MAPPING_H
#include "pmap_alloc_page.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 unsigned status,returned;
} pmap_steal_mapping_result;
typedef struct {
 mapper_word x[31],known_mask,sp,nzcv,q[64];
 unsigned sp_known,nzcv_known,q_known;
} pmap_steal_mapping_state;
/* Original 21G93 ABIs: 8106340(size,alignment); 813CC90(pmap,VA,PA,
 * prot,fault_type,flags,wired,options), ninth mapping_type byte at caller SP.
 * Profile8 requires active PAC actions17/18. q[] is raw Q0..Q31 low/high.
 * Finite mapping/expand prefix, not a successful mapping service. The actual
 * missing-table arm reuses pmap_page_alloc on the same Bus. */
int vm_pmap_steal_mapping_reference(const mapper_bus*,mapper_word entry,
 const mapper_word x[31],mapper_word sp,mapper_word return_pc,
 const mapper_word q[64],mapper_word nzcv,unsigned profile,
 service_table_invoke_fn,void*,pmap_steal_mapping_result*,pmap_steal_mapping_state*);
#endif
