#ifndef VM_SPTM_BOOT_SWITCH_H
#define VM_SPTM_BOOT_SWITCH_H
#include "sptm_boot_allocate.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word phase_flags,converted;
 unsigned status,returned;
} sptm_boot_switch_result;
/* Active88770 frame after region/qsort return. Entry89098; explicit
 * known-mask state and real architecture actions. Continue toward the new
 * table switch; stop at the first unresolved original helper/action. */
int vm_sptm_boot_switch_state_at_reference(const mapper_bus*,mapper_word,
 mapper_word,const sptm_boot_allocate_state*,unsigned,
 service_table_invoke_fn,void*,sptm_boot_switch_result*,sptm_boot_allocate_state*);
#endif
