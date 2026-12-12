#ifndef ANE_MMU_RUNTIME_RTOS_TIMER_H
#define ANE_MMU_RUNTIME_RTOS_TIMER_H
#include "mmu_runtime_object_registry.h"
enum { RTOS_TIMER_SERIALIZED_SINGLE_PE=1 };
typedef struct {
    service_table_call pending;
    mapper_word value,config,rtos_timer,gp_timer,stop,missing,width,daif;
    mapper_word reads,writes,actions,allocations;
    unsigned status,returned;
} rtos_timer_result;
/* Actual7CE8..7D5C: real method-heap allocation,904C/3AD80 construction,
 * named-object registry,5087B8 RTOSTimer publication and optional GPTimer0
 * publication through the current config's output pointer. Function ABI
 * predicts nonstack effects/X0; the Bus owns every RAM/architecture input.
 * Hook and IRQ/timer/accounting implementations execute on this same Bus.
 * status1/2/3/4 = missing read/write/action/unimplemented original boundary. */
int runtime_rtos_timer_initialize(const mapper_bus *,mapper_word config,
    mapper_word daif,unsigned execution_profile,service_table_invoke_fn,
    void *,rtos_timer_result *);
#endif
