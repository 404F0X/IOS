#ifndef ANE_MMU_RUNTIME_SERVICE_TABLE_H
#define ANE_MMU_RUNTIME_SERVICE_TABLE_H
#include "mmu_runtime_callback_vector.h"
#include "mmu_runtime_device_dispatch.h"

typedef struct {
    mapper_word pc,target,arguments[8],defined_argument_mask,return_pc;
} service_table_call;
typedef struct {
    mapper_word value,stop,missing,width,daif;
    unsigned status,returned;
} service_table_callee_result;
typedef int (*service_table_invoke_fn)(void *,const service_table_call *,
                                       service_table_callee_result *);
typedef struct {
    callback_vector_result allocator;
    device_dispatch_result device;
    service_table_call pending;
    mapper_word value,stop,missing,width,daif,table,old_capacity,new_capacity;
    mapper_word worker,invokes;
    unsigned status,returned;
} service_table_result;

/* A3AFC is a distinct 72-byte/entry table, not the16-byte callback vector.
 * Entry A3988 runs its real caller, including command20 dispatch through
 * D8890 and the protected table growth. External methods/factory calls use
 * invoke; a missing callback stops at the real call with its defined args.
 * No result, allocator address, architecture bank or RAM comes from a trace.
 * Read/write/action must operate on the same current Bus. DAIF is explicit;
 * action DAIFSET/CLR and MRS must implement actual architecture semantics.
 * Status0=returned,1=read,2=write,3=action,4=pending external/unsupported.
 * Failed calls retain preceding real writes and their strict inner stop.
 */
int runtime_service_table_reference(const mapper_bus *,mapper_word entry,
    mapper_word argument,mapper_word caller_return,mapper_word daif,
    service_table_invoke_fn,void *invoke_opaque,service_table_result *);
#endif
