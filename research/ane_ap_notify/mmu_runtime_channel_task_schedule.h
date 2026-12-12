#ifndef ANE_CHANNEL_TASK_SCHEDULE_H
#define ANE_CHANNEL_TASK_SCHEDULE_H
#include "mmu_runtime_thread_svc.h"
#include "mmu_runtime_thread_schedule.h"
#include "mmu_runtime_worker.h"
/* Same-Bus connection to the recovered real exception, context and selector
 * algorithms. Bank known-mask and all RAM/actions come from the current
 * caller; no profile, counter, context or register value is synthesized. */
int runtime_channel_task_svc_transition(const thread_svc_frame *,
    const thread_svc_bank *,unsigned profile,mapper_word word,
    thread_svc_transition_result *);
int runtime_channel_task_eret_transition(const thread_svc_frame *,
    const thread_svc_bank *,unsigned profile,mapper_word word,
    thread_svc_transition_result *);
int runtime_channel_task_context(const mapper_bus *,const thread_svc_frame *,
    thread_svc_context_result *);
int runtime_channel_task_selector(const mapper_bus *,const thread_schedule_frame *,
    mapper_word daif,thread_schedule_result *);
/* Actual first Task trampoline38738 and its semaphore wait. Accounting
 * query helpers retain their established function ABI (private stack and
 * volatile registers are not outputs); escaped wait records are outputs. */
int runtime_channel_task_start_wait(const mapper_bus *,const thread_svc_frame *,
    mapper_word daif,worker_result *);
int runtime_channel_task_caller_post(const mapper_bus *,const thread_svc_frame *,worker_result *);
int runtime_channel_task_wait_return(const mapper_bus *,const thread_svc_frame *,worker_result *);
#endif
