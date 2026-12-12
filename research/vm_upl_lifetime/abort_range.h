#ifndef VM_UPL_ABORT_RANGE_H
#define VM_UPL_ABORT_RANGE_H
#include "error_completion.h"
typedef struct {
    service_table_call pending;
    mapper_word value,stop,missing,width,reads,writes,actions;
    mapper_word upl,page,work,offset,work_count,mask;
    unsigned status,returned,reached_boundary;
} upl_abort_range_result;
/* Actual80FFD54 entry dependency prefix, or actual81000F0 per-page interior.
 * The latter consumes this caller's X19..X28 and SP+50/+58/+5C. It stops at
 * the next-page810003C boundary or a real unresolved callee/missing access.
 * Entries are explicit function/interior ABIs, with opaque caller return PAC.
 * No allocation return, page lookup or completed VM operation is supplied. */
int upl_abort_range_reference(const mapper_bus *,mapper_word entry,
    const mapper_word registers[31],mapper_word sp,service_table_invoke_fn,
    void *,upl_abort_range_result *);
typedef struct {
    upl_error_completion_result caller;
    upl_abort_range_result abort;
    mapper_word reads,writes,actions;
    unsigned abort_entered;
} upl_error_abort_result;
/* Calls the actual abort prefix on this same Bus and caller SP, preserving
 * both the cluster_iodone pending call and the deepest strict dependency. */
int upl_error_abort_reference(const mapper_bus *,const mapper_word registers[31],
    mapper_word sp,service_table_invoke_fn,void *,upl_error_abort_result *);
#endif
