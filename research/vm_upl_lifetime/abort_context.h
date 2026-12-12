#ifndef VM_UPL_ABORT_CONTEXT_H
#define VM_UPL_ABORT_CONTEXT_H
#include "error_completion.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word upl,vector,thread,work,context,limit,offset,size,sp;
 mapper_word registers[31],valid_register_mask;
 unsigned status,reached_boundary;
} upl_abort_context_result;
enum { UPL_ABORT_CONTEXT_STRICT_ATOMICS=0,UPL_ABORT_CONTEXT_SERIAL_SINGLE_PE=1 };
/* Real post-zalloc entry80FFE00; X0=context orNULL is a declared allocator-
 * outcome interior ABI, not an allocation service. X19=delayed limit,
 * X20=offset,X23=empty*,X24=error,X25=UPL,W26=size; SP is the actual abort
 * private-frame base. MRS goes through Bus action8 with the exact word.
 * CASA requires explicit profile1 and this Bus's actual UPL lock word.
 * Stops at actual object-lock80E9F58, contended acquisition802BD98, shared lock
 *80EA90C, or early cleanup810054C/5D4/608; it never supplies their success.
 * registers[] is a logical function-ABI carrier, NOT a complete CPU Frame.
 * valid_register_mask declares only X19..X28 and defined pending-call args/
 * X30; preceding real stack writes stay on the Bus for cleanup to consume.
 */
int upl_abort_context_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,unsigned atomic_profile,
 service_table_invoke_fn,void*,upl_abort_context_result*);
#endif
