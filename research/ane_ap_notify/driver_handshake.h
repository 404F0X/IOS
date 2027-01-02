#ifndef ANE_DRIVER_HANDSHAKE_H
#define ANE_DRIVER_HANDSHAKE_H
#include "mmu_runtime_service_table.h"
typedef struct {
    mapper_word value,stop,missing,width,reads,writes,actions,offset,handshake,device_address;
    service_table_call pending;
    unsigned status,returned;
} driver_handshake_result;
/* PC is a full target KC VA. Entries: 8EA1C64 constructor, 8EA1D4C offset
 * allocation, 8ECC9B8 ANE_Init request/writer prefix, 8ECCA9C independent
 * post-log interior writer/publication ABI. Registers
 * are explicit function/interior ABI inputs; no live device values inferred.
 * The producer stops before the first ACK read8ECCBB8, not ANE_Init return.
 * Typed allocation/debug dump/logging remain real invoke boundaries.
 * Without actual logging implementation the two writer scopes are unjoined. */
int driver_handshake_reference(const mapper_bus*,mapper_word entry,
    const mapper_word registers[31],mapper_word sp,service_table_invoke_fn,void*,
    driver_handshake_result*);
#endif
