#ifndef ANE_DRIVER_RESOURCE_MAP_H
#define ANE_DRIVER_RESOURCE_MAP_H
#include "driver_shared_resource.h"
typedef struct {
    driver_shared_resource_result core;
    mapper_word actions,command,device_address,trace_thread,trace_id,trace_emit,trace_enable;
} driver_resource_map_result;
/* Full 8EA7B0C..8EA8034 mapping helper; interior entries8EA7B98/BDC/CD8/
 * F38/F3C/FC8 retain explicit live-register/current-stack ABI. Full entry
 * allocates its own0xD0 frame. No allocation/segment/map return is supplied.
 * Original descriptor16-bit getters/setters86685FC/86685F0 run directly.
 * tracing84197D8->841A514 disabled path executes its actual thread/global
 * reads. Enabled tracing stops841A554; native tracing is not a log sink.
 * bus.action(MAPPER_MRS,PC,raw_word,&value) supplies explicit current bank.
 */
int driver_resource_map_reference(const mapper_bus *,mapper_word entry,
    const mapper_word registers[31],mapper_word sp,driver_shared_resource_pauth_fn,
    driver_shared_resource_invoke_fn,void *,driver_resource_map_result *);
int driver_resource_trace_reference(const mapper_bus *,const mapper_word registers[31],
    mapper_word caller_return,driver_resource_map_result *);
/* Actual C composition: factory invokes original disabled-trace algorithm and
 * the mapping helper in this very Bus, with strict external methods forwarded.
 * Other entries are dispatched to the corresponding real component. */
int driver_resource_chain_reference(const mapper_bus *,mapper_word entry,
    const mapper_word registers[31],mapper_word sp,driver_shared_resource_pauth_fn,
    driver_shared_resource_invoke_fn,void *,driver_resource_map_result *);
#endif
