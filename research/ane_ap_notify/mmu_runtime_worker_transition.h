#ifndef ANE_MMU_RUNTIME_WORKER_TRANSITION_H
#define ANE_MMU_RUNTIME_WORKER_TRANSITION_H
#include "mmu_runtime_scheduler_init.h"

enum { WORKER_TRANSITION_SERIALIZED_SINGLE_PE=1 };
typedef struct {
    cache_control_call pending;
    mapper_word value,stop,missing,width,daif,receiver,old_state,new_state;
    mapper_word callbacks,reads,writes,actions,calls;
    unsigned status,returned;
} worker_transition_result;
/* Actual A3FC4 state transition and A3F50 vector traversal. Inputs are the
 * same Bus's object, state arguments, DAIF and explicit serialized-CAS profile.
 * The known98530 state1->21 branch executes directly. The9EC3C record/logger/
 * registry lifecycle and8830 callback use their real C components. Unknown
 * callbacks use invoke and retain their defined mask/return PC on failure.
 * Timer/accounting, priority/inheritance/ready-list operations and the
 * protected/deferred scheduler request execute on the current Bus.
 * status1/2/3 = missing read/write/action; 4 = strict unresolved original path.
 * A pending9B764 SVC returns status3, missing=D4000001,width4,returned0.
 * This function ABI preserves ordinary non-stack effects, not a CPU Frame.
 * Link worker_records.c, worker_boot_callback.c and timer.c alongside it;
 * the priority/ready algorithms are reused internally with private names.
 */
int runtime_worker_transition_reference(const mapper_bus *,mapper_word receiver,
    mapper_word old_state,mapper_word new_state,mapper_word notify,
    mapper_word return_pc,mapper_word daif,unsigned execution_profile,
    cache_control_invoke,void *,worker_transition_result *);
#endif
