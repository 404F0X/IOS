#ifndef ANE_MMU_RUNTIME_ENVIRONMENT_H
#define ANE_MMU_RUNTIME_ENVIRONMENT_H
#include "mmu_runtime_service_table.h"

enum { ENVIRONMENT_SERIALIZED_SINGLE_PE=1 };
typedef struct {
    service_table_call pending;
    mapper_word value,environment,stop,missing,width,daif,reads,writes,allocations;
    mapper_word pools[7],heap_resource,tree_resource,print_lock;
    unsigned status,returned;
} environment_result;

/* Actual7CA4 ->1DC20 resource-pool initialization and1DEDC lazy resource
 * helper, through return7CAC. The seven pool constructors, queue consumers,
 * base/object-registry and allocator execute their independent target
 * algorithms on this same Bus. Callee-private stack scratch is C storage;
 * only nonstack accesses and X0/return state belong to this function ABI.
 * Shared mutations require the explicit serialized single-PE profile.
 * Unresolved hooks/callees use invoke and retain their actual strict stop.
 * There is no cold-state, allocator-return or successful-callback default.
 * The internal invoke bridge executes1E190/1E1C8 tree hooks,94644/99B4C
 * clock methods andA4490/A46EC accounting queries. Other targets remain
 * strict unless supplied by the caller's actual implementation.
 * Link environment_pools.c, object_registry.c, environment_hooks.c,
 * sync.c and timer.c once. The pool library privately reuses thread.c. */
int runtime_environment_initialize(const mapper_bus *,mapper_word environment,
    mapper_word return_pc,mapper_word daif,unsigned execution_profile,
    service_table_invoke_fn,void *,environment_result *);
#endif
