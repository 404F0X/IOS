#ifndef VM_UPL_OBJECT_LOCK_H
#define VM_UPL_OBJECT_LOCK_H
#include "error_completion.h"

enum { UPL_LOCK_STRICT_ATOMIC=0,UPL_LOCK_SERIAL_SINGLE_PE=1 };
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word object,lock,thread,previous,next,attempts;
 unsigned status,returned;
} upl_object_lock_result;
/* entry80E9F58 takes vm_object, entry802DC10 takes its rwlock. Exact MRS
 * TPIDR_EL1 is a Bus action8. Profile1 serializes LDXR/CASA on one PE;
 * failed CASA writes the observed old value in this Unicorn MAX oracle
 * profile. Private PAC return/spills are a function ABI. The kernel-object
 * PACIZA/trace branch and slow/panic callees retain precise strict bounds. */
int upl_object_lock_reference(const mapper_bus*,mapper_word entry,
 mapper_word object_or_lock,mapper_word return_pc,unsigned atomic_profile,
 service_table_invoke_fn,void*,upl_object_lock_result*);
#endif
