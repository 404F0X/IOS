#ifndef VM_UPL_DELAYED_WORK_H
#define VM_UPL_DELAYED_WORK_H
#include "error_completion.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word object,thread,work,page,mask,local_free;
 unsigned status,returned,reached_record_boundary;
} upl_delayed_work_result;
enum { UPL_DELAYED_STRICT_ARCH=0, UPL_DELAYED_SERIAL_SINGLE_PE=1 };
/* Full target811097C entry, or explicitly omitted-lock/prologue record ABI
 * 8110A1C. Interior X24 points at dw_mask (record+8), X22=local_free_q,
 * X20=remaining count, SP+C=saved tag. No lock ownership is inferred.
 * That interior stops at the natural8110A10 next-record boundary, before
 * decrement/unlock; it is not whole-function completion.
 * Actual pending VM/pmap/free/wakeup operations require a real invoke.
 * Full-entry MRS never defaults; optional serialized-single-PE CAS semantics
 * require profile1 and this Bus's actual lock-word/thread backing.
 */
int upl_delayed_work_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,unsigned profile,
 service_table_invoke_fn,void*,upl_delayed_work_result*);
#endif
