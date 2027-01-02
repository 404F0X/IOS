#ifndef VM_ZONE_SUBMAP_PRODUCER_H
#define VM_ZONE_SUBMAP_PRODUCER_H
#include "../ane_ap_notify/mmu_runtime_service_table.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word index,start,end,size,owner,map,parent;
 unsigned status,returned,published;
} zone_submap_producer_result;
/*87321E0 full front-end to real dependencies;87323D8 is the explicit
 * post-map-enter publication interior ABI. Registers and SP are actual A64
 * inputs; latter entry requires the original function's local SP. No map,
 * allocator or map-enter success return is provided by this implementation.
 * kmem_suballoc's real prelude reaches authentication or map-create/zalloc. */
int vm_zone_submap_producer_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,mapper_word return_pc,
 service_table_invoke_fn,void*,zone_submap_producer_result*);
#endif
