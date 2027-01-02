#ifndef VM_UPL_ABORT_DELAYED_H
#define VM_UPL_ABORT_DELAYED_H
#include "abort_finish.h"
#include "delayed_work.h"
typedef struct {
    upl_abort_finish_result caller;
    upl_delayed_work_result delayed;
    mapper_word reads,writes,actions;
    unsigned delayed_entered;
} upl_abort_delayed_result;
/* Same-Bus page -> final-work flush -> actual delayed-work function.
 * Current thread/queue lock and all downstream callees remain explicit. */
int upl_abort_delayed_reference(const mapper_bus *,const mapper_word registers[31],
    mapper_word sp,service_table_invoke_fn,void *,upl_abort_delayed_result *);
#endif
