#ifndef ANE_MMU_RUNTIME_HEAP_H
#define ANE_MMU_RUNTIME_HEAP_H
#include <stdint.h>

typedef uint64_t heap_word;
typedef heap_word (*heap_read_fn)(heap_word address, unsigned width);
typedef void (*heap_write_fn)(heap_word address, heap_word low,
                              heap_word high, unsigned width);
typedef int (*heap_backed_fn)(heap_word address, unsigned width);
typedef struct {
    heap_word heap, extent_base, extent_size, sentinel, allocation;
    heap_word allocation_size, stop, missing, missing_size;
} heap_result;

/* Independent algorithm from the saved first sentinel-store Frame through
 * actual registration and first configuration allocation. Reads see initial
 * RAM plus these writes. Full stack/CPU execution is checked by Unicorn. */
int runtime_heap_reference(const heap_word registers[31], heap_word sp,
                           heap_read_fn read, heap_write_fn write,
                           heap_backed_fn backed, heap_result *result);
#endif
