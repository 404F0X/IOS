#ifndef VM_SPTM_BOOT_LAYOUT_SORT_H
#define VM_SPTM_BOOT_LAYOUT_SORT_H
#include "sptm_boot_allocate.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions,rows;
 mapper_word comparisons,swaps,sort_calls;
 unsigned status,returned;
} sptm_boot_layout_sort_result;
/* Actual89094 region call and its real qsort tail, returning to89098
 * on the still active88770 frame. Inputs and state stay on this Bus. */
int vm_sptm_boot_layout_sort_state_at_reference(const mapper_bus*,mapper_word,
 mapper_word,const sptm_boot_allocate_state*,unsigned,
 service_table_invoke_fn,void*,sptm_boot_layout_sort_result*,
 sptm_boot_allocate_state*);
#endif
