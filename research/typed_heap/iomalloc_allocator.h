#ifndef RECOVERED_IOMALLOC_ALLOCATOR_H
#define RECOVERED_IOMALLOC_ALLOCATOR_H
#include "iomalloc_type.h"
typedef struct {
    mapper_word value,value2,stop,missing,width,reads,writes,actions;
    mapper_word heap,zone,stats,size,flags,thread,cache;
    service_table_call pending;
    unsigned status,returned;
} iomalloc_allocator_result;
/* Real allocator entries 8026C54 / 8088EB0, full KC VAs. No missing inventory
 * defaults. MRS goes through action8 with its exact raw opcode; thread writes
 * go through the same bus. Allocation helpers remain actual invoke/strict
 * boundaries. Successful nested allocations need a later post-allocation
 * continuation; no allocation success is synthesized by this prefix API. */
int iomalloc_allocator_reference(const mapper_bus*,mapper_word entry,
    const mapper_word arguments[4],mapper_word return_pc,
    service_table_invoke_fn,void*,iomalloc_allocator_result*);
/* 8088EB0 or its 8026C54 small allocation caller with explicit magazine
 * inventory. The latter returns X1 = selected length and stops before
 * page-end adjustment when that path needs metadata. Reuses the strict
 * prefix, then consumes a slot, updates statistics and preemption, and
 * executes the 7FC6720 zero scan. X0/value is the consumed pointer and
 * X1/value2 is its zone size. Slow paths retain their real calls/stops.
 * Private callee spills are excluded from this function-ABI projection. */
int iomalloc_zone_cache_reference(const mapper_bus*,mapper_word entry,
    const mapper_word arguments[4],mapper_word return_pc,
    service_table_invoke_fn,void*,iomalloc_allocator_result*);
typedef struct {
    const mapper_bus *bus;
    service_table_invoke_fn next;
    void *opaque;
    iomalloc_allocator_result *result;
    mapper_word calls,reads,writes,actions;
} iomalloc_allocator_context;
/* Direct invoke adapter for iomalloc_type or driver_handshake_alloc. Initialize
 * this context explicitly with this same Bus and result storage. Known actual
 * allocator calls execute C; other calls forward or strictly stop. */
int iomalloc_allocator_invoke(void*,const service_table_call*,service_table_callee_result*);
/* Opt into consuming stocked magazines for calls through typed views. */
int iomalloc_zone_cache_invoke(void*,const service_table_call*,service_table_callee_result*);
#endif
