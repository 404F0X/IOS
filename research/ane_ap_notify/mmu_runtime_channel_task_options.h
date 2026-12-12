#ifndef ANE_CHANNEL_TASK_OPTIONS_H
#define ANE_CHANNEL_TASK_OPTIONS_H
#include "mmu_runtime_thread_factory.h"
/* Resume the actual9B224 call's captured registers/SP. X30 supplies the
 * original TaskPool continuation38644; no caller options are replaced. */
int runtime_channel_task_options_reference(const mapper_bus *,
    const mapper_word registers[31],mapper_word sp,mapper_word daif,
    unsigned profile,service_table_invoke_fn,void *,environment_pool_result *);
#endif
