#ifndef VM_PMAP_BOOTSTRAP_LOCK_GROUP_H
#define VM_PMAP_BOOTSTRAP_LOCK_GROUP_H
#include "pmap_bootstrap_frame.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word q_known_mask,compact_id,group,helper_returns;
 unsigned status,returned;
} pmap_bootstrap_lock_group_result;
/* Real lck_grp_init caller continuation, same stack/active PAuth domain.
 * q_known_mask uses one bit per complete128-bit Q register. Unknown saved
 * GPR input is strict; this tested closure never materializes unknown data.
 * Runtime lock, slab growth, overflow and untested copy arms stay strict. */
int vm_pmap_bootstrap_lock_group_reference(const mapper_bus*,mapper_word entry,
 const pmap_steal_mapping_state*,mapper_word q_known_mask,
 pmap_bootstrap_lock_group_result*,pmap_steal_mapping_state*);
#endif
