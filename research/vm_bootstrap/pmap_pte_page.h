#ifndef VM_PMAP_PTE_PAGE_H
#define VM_PMAP_PTE_PAGE_H
#include "macho_query.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions,ptd,pvh;
 unsigned status,returned;
} pmap_pte_page_result;
typedef struct {
 mapper_word x[31],known_mask,sp,nzcv;
 unsigned sp_known,nzcv_known;
} pmap_pte_page_state;
/* 21G93 entries 814105C (pmap, table VA, VA, level, alloc_ptd) and
 * 814E924 (allocation flags). Profile8 requests actual PACIBSP/RETAB via
 * actions17/18; *out initially contains the instruction's SP modifier.
 * Other profiles stop before the first PAC instruction. */
int vm_pmap_pte_page_reference(const mapper_bus*,mapper_word entry,
 const mapper_word x[31],mapper_word sp,mapper_word return_pc,unsigned profile,
 service_table_invoke_fn,void*,pmap_pte_page_result*);
int vm_pmap_pte_page_state_reference(const mapper_bus*,mapper_word entry,
 const mapper_word x[31],mapper_word sp,mapper_word return_pc,unsigned profile,
 service_table_invoke_fn,void*,pmap_pte_page_result*,pmap_pte_page_state*);
#endif
