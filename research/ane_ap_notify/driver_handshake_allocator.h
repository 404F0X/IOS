#ifndef ANE_DRIVER_HANDSHAKE_ALLOCATOR_H
#define ANE_DRIVER_HANDSHAKE_ALLOCATOR_H
#include "driver_handshake_alloc.h"
#include "../typed_heap/iomalloc_allocator.h"
typedef struct {
    driver_handshake_alloc_result connected;
    iomalloc_allocator_result allocator;
    mapper_word reads,writes,actions,allocator_calls;
    unsigned status;
} driver_handshake_allocator_result;
/* Execute the actual AP driver -> typed wrapper -> allocator connection on one
 * Bus. Nested result layouts remain unchanged; pending calls at each layer
 * are retained. Totals cover these connected components, excluding unknown
 * work inside a caller-supplied external invoke. No allocation result or
 * metadata/inventory is supplied by this connection. */
int driver_handshake_allocator_reference(const mapper_bus*,mapper_word entry,
    const mapper_word registers[31],mapper_word sp,service_table_invoke_fn,void*,
    driver_handshake_allocator_result*);
#endif
