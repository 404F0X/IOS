#ifndef ANE_DRIVER_HANDSHAKE_ALLOC_H
#define ANE_DRIVER_HANDSHAKE_ALLOC_H
#include "driver_handshake.h"
#include "../typed_heap/iomalloc_type.h"
typedef struct {
    driver_handshake_result driver;
    iomalloc_type_result typed;
    mapper_word reads,actions,typed_calls;
    unsigned status;
} driver_handshake_alloc_result;
/* Existing outer API and both result layouts remain unchanged. The wrapper
 * directly executes the typed front end on this same mapper_bus; every other
 * actual callee forwards to invoke, or strictly stops when invoke is NULL.
 * driver.pending preserves the outer typed call; typed.pending preserves its
 * nested allocator call. reads/actions sum both components, excluding work
 * hidden inside an external invoke. typed is the latest typed-call result.
 */
int driver_handshake_alloc_reference(const mapper_bus*,mapper_word entry,
    const mapper_word registers[31],mapper_word sp,service_table_invoke_fn,void*,
    driver_handshake_alloc_result*);
#endif
