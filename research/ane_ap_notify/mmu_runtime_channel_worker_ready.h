#ifndef ANE_CHANNEL_WORKER_READY_H
#define ANE_CHANNEL_WORKER_READY_H
#include "mmu_runtime_worker.h"
/* Consume the genuine27D88 return Frame at11FA0. Signal the real channel's
 * +50 semaphore and wait on its +58 semaphore using this Bus's scheduler,
 * locks, counters and escaped stack. No IRQ registration result is supplied.
 * Stops at the first pending SVC9B764 or next worker wait boundary12094.
 * The original Worker status/read/write/action conventions apply. */
int runtime_channel_worker_ready_reference(const mapper_bus *,
    const thread_svc_frame *,worker_result *);
#endif
