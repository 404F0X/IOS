#ifndef ANE_MMU_RUNTIME_CALLBACKS_HEAP_H
#define ANE_MMU_RUNTIME_CALLBACKS_HEAP_H
#include "mmu_runtime_callbacks.h"
#include "mmu_runtime_heap.h"

typedef struct {
    ane_callback_result registration;
    heap_result heap;
    uint64_t service_calls, allocation_calls, lock_calls, unlock_calls;
    uint64_t unsupported_target;
    int32_t heap_error;
} ane_callbacks_heap_result;

/* The supplied invoke member is ignored. These entries execute the existing
 * heap allocator/mutex C algorithms against read/write on this same Bus.
 * Internal helper accesses have pc=0 because heap callbacks expose no PC.
 * No stack operations or cached effects/allocator receipts are consumed. */
int ane_callback_register_heap(const ane_callback_bus *, uint64_t callback,
                              uint32_t event_class, ane_callbacks_heap_result *);
int ane_callback_register_heap_resume955f4(const ane_callback_bus *, uint64_t callback,
                                         uint64_t table, uint32_t index,
                                         ane_callbacks_heap_result *);
#endif
