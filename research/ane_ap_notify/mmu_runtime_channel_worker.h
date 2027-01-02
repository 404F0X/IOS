#ifndef ANE_RUNTIME_CHANNEL_WORKER_H
#define ANE_RUNTIME_CHANNEL_WORKER_H
#include "mmu_runtime_channel_objects.h"
/* Same-Bus producer/worker function ABI. 940B4 actually allocates;11840
 * constructs the base channel;11BA4 sets optional callbacks;11D3C issues
 * the true TaskPool request.11F2C resolves this executing task's own opaque
 * context and issues the exact IRQ-registration ABI. Unknown callees and
 * memory/action inputs remain strict; no callback or allocation succeeds
 * by assumption. profile1 is the established serialized single-PE ABI. */
int runtime_channel_worker_reference(const mapper_bus *,mapper_word entry,
    const mapper_word registers[31],mapper_word incoming_sp,
    mapper_word caller_return,mapper_word daif,unsigned profile,
    service_table_invoke_fn,void *,channel_ipc_result *);
#endif
