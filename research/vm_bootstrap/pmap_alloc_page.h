#ifndef VM_PMAP_ALLOC_PAGE_H
#define VM_PMAP_ALLOC_PAGE_H
#include "pmap_pte_page.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions,page,physical,stolen;
 unsigned status,returned,initialized,enqueued;
} pmap_alloc_page_result;
/* 814CDE8 is SPTM pmap_page_alloc(ppa,options). Profile8 requires actual
 * PAC actions17/18 and serialized software LSE. Action9 requests DAIF.
 * Also exposes inlined810680C initialization to810683C, and actual
 * vm_page_release_startup8106CCC (ordinary queue branch). No page service. */
int vm_pmap_alloc_page_reference(const mapper_bus*,mapper_word entry,
 const mapper_word x[31],mapper_word sp,mapper_word final_pc,unsigned profile,
 service_table_invoke_fn,void*,pmap_alloc_page_result*,pmap_pte_page_state*);
#endif
