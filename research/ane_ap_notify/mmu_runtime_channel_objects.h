#ifndef ANE_MMU_RUNTIME_CHANNEL_OBJECTS_H
#define ANE_MMU_RUNTIME_CHANNEL_OBJECTS_H
#include "mmu_runtime_channel_ipc.h"
/* Actual32C7C formatter;6BE0/6AAC derived construction;11840 base;
 * 3751C SignalPool reservation;11BA4/11BAC/3C058/11D3C/12408 helpers.
 * Entry11898 continues the actual saved11840 stack through its6AAC caller:
 * X19=object,X20=pool-global address,X21=count,X22=variant,X23=tag,X24=table;
 * priority is restored from the original saved X20 at SP+10. Entry6AE0
 * instead starts with the real base-return registers. Caller_return is the
 * derived constructor's caller boundary. Private spill/scratch effects are
 * a function-ABI abstraction; the required escaped save is actually read.
 * Uses only the supplied Bus; unknown methods retain exact pending ABI. */
int runtime_channel_objects_reference(const mapper_bus *,mapper_word entry,
    const mapper_word registers[31],mapper_word sp,mapper_word caller_return,
    mapper_word daif,unsigned profile,service_table_invoke_fn,void *,
    channel_ipc_result *);
#endif
