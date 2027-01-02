#ifndef VM_PMAP_BOOTSTRAP_FRAME_H
#define VM_PMAP_BOOTSTRAP_FRAME_H
#include "pmap_bootstrap_features.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word frame_base,saved_lr,caller_sp;
 unsigned status,returned;
} pmap_bootstrap_frame_result;
/* Genuine pmap_bootstrap entry prologue. Unknown live-ins stay unknown;
 * Action17 signs its actual LR/SP under the caller's explicit CPU context.
 * The first lck_grp_init call remains pending, never a successful service.
 * This producer cannot turn an unrelated mid-function ABI into a return. */
int vm_pmap_bootstrap_frame_reference(const mapper_bus*,mapper_word entry,
 const pmap_steal_mapping_state*,pmap_bootstrap_frame_result*,pmap_steal_mapping_state*);
#endif
