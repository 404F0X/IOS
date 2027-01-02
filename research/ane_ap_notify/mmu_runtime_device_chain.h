#ifndef ANE_RUNTIME_DEVICE_CHAIN_H
#define ANE_RUNTIME_DEVICE_CHAIN_H
#include "mmu_runtime_device_mapper.h"
#include "mmu_runtime_device_dispatch.h"
typedef struct {
    device_dispatch_result dispatch;
    mapper_result mapper;
    mapper_word mapper_calls,call_pc,arguments[4],ttbr,daif;
    mapper_word stop,missing,missing_size;
    unsigned status;
} device_chain_result;
/* Same-Bus composition. Memory callbacks must route Device mappings to an
 * explicit peripheral port; ordinary RAM backing cannot supply Device data.
 * Mapper failure exposes its inner PC/address/width as the top-level stop;
 * dispatch's own failed-invoke result remains available alongside it. */
int runtime_device_chain(const mapper_bus *,const mapper_word registers[31],
                         mapper_word ttbr,mapper_word daif,device_chain_result *);
#endif
