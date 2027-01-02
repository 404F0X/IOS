#ifndef VM_UPL_ABORT_FINISH_H
#define VM_UPL_ABORT_FINISH_H
#include "abort_range.h"
typedef struct {
    upl_abort_range_result page;
    service_table_call pending;
    mapper_word stop,missing,width,reads,writes;
    mapper_word upl,object,shadow,offset,vector,occupied,empty_published;
    unsigned status,reached_boundary;
} upl_abort_finish_result;
/* Actual81003BC occupancy/activity-end tail; alternatively81000F0 composes
 * the existing real per-page algorithm, next-page decision and this tail.
 * The full caller X19..X28 and SP locals are explicit ABI inputs. Requests
 * use this Bus only. Unknown VM locks/collapse/work/wakeup remain strict.
 * reached_boundary is before810050C (not a completed upl_abort_range). */
int upl_abort_finish_reference(const mapper_bus *,mapper_word entry,
    const mapper_word registers[31],mapper_word sp,service_table_invoke_fn,
    void *,upl_abort_finish_result *);
#endif
