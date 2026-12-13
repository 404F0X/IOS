#ifndef VM_SPTM_BOOT_LAYOUT_COMMIT_H
#define VM_SPTM_BOOT_LAYOUT_COMMIT_H
#include "sptm_boot_allocate.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word commit_calls,pages_requested,processed;
 unsigned status,returned;
} sptm_boot_layout_commit_result;
/* Active88770 frame89028..89094, before the descriptor-region merge call. */
int vm_sptm_boot_layout_commit_state_at_reference(const mapper_bus*,
 mapper_word image_base,mapper_word entry,const sptm_boot_allocate_state*,
 unsigned profile,service_table_invoke_fn,void*,
 sptm_boot_layout_commit_result*,sptm_boot_allocate_state*);
#endif
