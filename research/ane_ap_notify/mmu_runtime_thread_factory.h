#ifndef ANE_MMU_RUNTIME_THREAD_FACTORY_OPTIONS_H
#define ANE_MMU_RUNTIME_THREAD_FACTORY_OPTIONS_H
#include "mmu_runtime_environment_pools.h"
/* Actual9B224 ABI: X0..X7 retain name, entry, context, stack, length,
 * priority, count and kinds. The parallel values pointer is loaded from
 * incoming_sp by the actual9B3D4 instruction. No empty-options substitution.
 * Explicit serialized single-PE profile1; all allocation/registry/clock/
 * accounting algorithms use this Bus, unresolved dependencies remain strict.
 * Function ABI predicts nonprivate RAM, ordered accesses, return and arch;
 * original-word validation covers GPR/SIMD/private stack details.
 */
int runtime_thread_factory_options_reference(const mapper_bus *,
    const mapper_word arguments[8],mapper_word incoming_sp,
    mapper_word caller_return,mapper_word daif,unsigned execution_profile,
    service_table_invoke_fn,void *,environment_pool_result *);
#endif
