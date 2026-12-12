#include "mmu_runtime_channel_task_options.h"
int runtime_channel_task_options_reference(const mapper_bus*bus,
    const mapper_word registers[31],mapper_word sp,mapper_word daif,
    unsigned profile,service_table_invoke_fn invoke,void*opaque,
    environment_pool_result*out)
{
    if(!registers)return runtime_thread_factory_options_reference(bus,0,sp,0,
        daif,profile,invoke,opaque,out);
    return runtime_thread_factory_options_reference(bus,registers,sp,
        registers[30],daif,profile,invoke,opaque,out);
}
