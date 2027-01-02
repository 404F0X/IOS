#ifndef SPTM_MAPPED_VIEW_H
#define SPTM_MAPPED_VIEW_H
#include "allocator.h"
/* Explicit storage ABI. physical[PA-physical_base] is canonical; the LAB
 * caller stack is independent storage outside every published VA region.
 * The component does not execute or infer any TTBR/SCTLR transition. */
struct mapped_view {
    uint8_t *physical;uint64_t physical_size,physical_base,base;
    uint8_t *lab_stack;uint64_t lab_stack_base,lab_stack_size;
    uint32_t complete_cold_cache;
    uint64_t stop_pc,allocations,maintenance_operations;
};
int sptm_mapped_publish(struct mapped_view *,uint64_t sparse_physical);
/* Actual89710 first allocator call through the rest of the CPU-stack loop,
 * final shared stacks and bit9 publication. Stops before the missing88770
 * PAC return context at89a8c; no fabricated enclosing-function return. */
int sptm_mapped_cpu_stacks(struct mapped_view *,uint64_t cpu_base,uint32_t index);
#endif
