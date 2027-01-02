#ifndef ANE_RUNTIME_CHANNEL_CACHE_MAINTAINED_H
#define ANE_RUNTIME_CHANNEL_CACHE_MAINTAINED_H
#include "mmu_runtime_channel_cache_initialized.h"
typedef struct {
    channel_cache_initialized_result initialized;
    mapper_word accepted_requests;
    unsigned request_domain_completed;
} channel_cache_maintained_result;
/* Same ordered initial Bus. An exact eight-request software maintenance
 * domain gates93068..93158, forwarding reads/requests to that Bus. It
 * provides no CPU value or physical cache effect. Missing acceptance stays
 * strict. All other operations retain the existing initialized interface. */
int runtime_channel_cache_maintained_reference(const mapper_bus *,mapper_word environment,
    const mapper_word callbacks[8],mapper_word entry,const mapper_word registers[31],
    mapper_word sp,mapper_word ret,mapper_word daif,unsigned profile,
    service_table_invoke_fn,void *,channel_cache_maintained_result *);
#endif
