#ifndef ANE_MMU_RUNTIME_EXTENT_H
#define ANE_MMU_RUNTIME_EXTENT_H
#include "mmu_runtime_heap.h"
typedef struct {
    heap_word heap,base,length,sentinel,free_head,stop,missing,missing_size;
} extent_result;

/* The actual retained936a8 registration Frame. Predict the sentinel/free-list
 * tail until99f98 returns to9f2e8, before the caller releases its lock.
 * The callback RAM already contains the newly declared raw storage. */
int runtime_extent_reference(const heap_word registers[31],heap_word sp,
                             heap_read_fn read,heap_write_fn write,
                             heap_backed_fn backed,extent_result *result);
#endif
