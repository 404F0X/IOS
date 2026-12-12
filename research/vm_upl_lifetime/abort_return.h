#ifndef VM_UPL_ABORT_RETURN_H
#define VM_UPL_ABORT_RETURN_H
#include "error_completion.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes;
 mapper_word upl,vector,thread,lock_word,work;
 unsigned status,returned,reached_vector_loop;
} upl_abort_return_result;
enum {UPL_ABORT_RETURN_STRICT_ATOMIC=0,UPL_ABORT_RETURN_SERIAL_SINGLE_PE=1};
/* Actual post-object-unlock interior810050C, early/error cleanup810054C,
 * 81005D4 or8100608, and post-UPL-unlock810056C. X/SP are this caller's
 * interior ABI. SERIAL_SINGLE_PE implements CASL against the current Bus;
 * it does not infer native thread/lock/context ownership or concurrency.
 * Real mutex slow unlock, vector mutation and zfree require real invoke.
 * Callee return PAC is the existing opaque ABI, not a native key claim. */
int upl_abort_return_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,unsigned profile,
 service_table_invoke_fn,void*,upl_abort_return_result*);
#endif
