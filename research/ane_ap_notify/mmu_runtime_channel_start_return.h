#ifndef ANE_CHANNEL_START_RETURN_H
#define ANE_CHANNEL_START_RETURN_H
#include "mmu_runtime_worker.h"
/* Continue only an actually restored9B768 context. Retained return addresses
 * distinguish the System Thread's outstanding post from the channel's wait.
 * Uses current-Bus stacks/locks/clock/queues; no method-return service. */
int runtime_channel_start_return_reference(const mapper_bus *,
    const thread_svc_frame *,worker_result *);
#endif
