#ifndef ANE_DRIVER_SHARED_ALLOCATOR_H
#define ANE_DRIVER_SHARED_ALLOCATOR_H
#include "driver_handshake_allocator.h"
typedef struct {
    mapper_word value,stop,missing,width,reads,writes,actions,calls,coalesces;
    service_table_call pending;
    unsigned status,returned;
} driver_shared_allocator_result;
/* Full KC VAs: 8EB5554 typed producer interior (X19=driver),
 * 8EA1FE4 DeviceMemoryManager::Free(offset), 8EA1CB4/8EA1D00 destroy,
 * 85ECED0 IOFreeTypeImpl. Existing ctor/allocate entries delegate to the
 * already-bound continuous driver->typed->allocator C on the SAME Bus.
 * No successful allocation/free service, view metadata, MMU/IOVA or lock
 * state is supplied. Interior producer stops at 8EB5570 after publication.
 * Function-ABI persistent effects are modeled; private stack is excluded.
 * Actual nested unknown calls retain their exact ABI and strict stop.
 */
int driver_shared_allocator_reference(const mapper_bus*,mapper_word entry,
    const mapper_word registers[31],mapper_word sp,
    service_table_invoke_fn,void*,driver_shared_allocator_result*);
#endif
