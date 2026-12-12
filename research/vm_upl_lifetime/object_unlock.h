#ifndef VM_UPL_OBJECT_UNLOCK_H
#define VM_UPL_OBJECT_UNLOCK_H
#include "abort_finish.h"
enum { UPL_UNLOCK_STRICT_ATOMIC=0,UPL_UNLOCK_SERIAL_SINGLE_PE=1,UPL_UNLOCK_WFE=13 };
typedef struct {
    service_table_call pending;
    mapper_word value,stop,missing,width,reads,writes,actions;
    mapper_word lock,previous,next,thread,attempts;
    unsigned status,returned;
} upl_object_unlock_result;
/*802E72C lck_rw_done, called with vm_object+8. CASL read/conditional write
 * requires the explicit serialized-single-PE ABI. TPIDR, WFE and wakeup or
 * priority/panic callees are genuine strict interfaces, never defaults. */
int upl_object_unlock_reference(const mapper_bus *,mapper_word lock,
    mapper_word return_pc,unsigned profile,service_table_invoke_fn,void *,
    upl_object_unlock_result *);
typedef struct {
    upl_abort_finish_result caller;
    upl_object_unlock_result unlock;
    mapper_word reads,writes,actions,unlock_calls;
} upl_abort_object_unlock_result;
/* Real abort tail -> real unlock(s), stopping before810050C, whose return
 * epilogue is a separate component. All producers/consumers use one Bus. */
int upl_abort_object_unlock_reference(const mapper_bus *,mapper_word entry,
    const mapper_word registers[31],mapper_word sp,unsigned profile,
    service_table_invoke_fn,void *,upl_abort_object_unlock_result *);
#endif
