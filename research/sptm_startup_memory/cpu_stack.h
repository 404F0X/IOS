#ifndef SPTM_CPU_STACK_H
#define SPTM_CPU_STACK_H
#include "allocator.h"
/* First actual CPU caller allocation.  Memory is the same target VA domain
 * as allocator.c.  A callback failure stops immediately and keeps earlier
 * successful writes.  No table pages or architecture state are invented. */
struct cpu_stack_result {
    struct alloc_result allocation;
    uint64_t page, pte_slot, pte, diagnostic_format, diagnostic_call;
    uint32_t lookup_levels, diagnostic;
};
/* Reuses the complete readable87334 body.  The private8789c service models
 * its checks and87100 lookup through the first leaf validation.  A valid
 * leaf returns an explicit87908 service boundary for a richer maintenance
 * provider; the present saved input takes the target's invalid-PTE panic. */
int sptm_cpu_stack_allocate(const struct alloc_services *,uint64_t base,
    uint32_t kind,uint32_t pages,uint32_t pool,struct cpu_stack_result *);
#endif
