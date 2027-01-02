#ifndef ANE_MMU_RUNTIME_IPI_MANAGER_H
#define ANE_MMU_RUNTIME_IPI_MANAGER_H
#include "mmu_runtime_object_registry.h"
enum { IPI_MANAGER_SERIALIZED_SINGLE_PE=1 };
typedef struct {
    service_table_call pending;
    mapper_word value,config,flag,stop,missing,width,daif,reads,writes,actions,allocations;
    unsigned status,returned;
} ipi_manager_result;
/* Actual7CC8..7CE8 caller (args[0]=configuration),89D8 wrapper, or28340
 * constructor (args=object,name,parent,flag). Executes real object-registry
 * allocation/base and environment lock hooks on this Bus. Function ABI
 * covers X0 and complete nonstack effects, without a native Frame claim.
 * Original callbacks other than known environment hooks require invoke;
 * no unknown callee succeeds. status1/2/3/4=read/write/action/unsupported.
 * Link with object_registry.c and environment_hooks.c.
 */
int runtime_ipi_manager_reference(const mapper_bus *,mapper_word entry,
    const mapper_word arguments[4],mapper_word return_pc,mapper_word daif,
    unsigned execution_profile,service_table_invoke_fn,void *,ipi_manager_result *);
#endif
