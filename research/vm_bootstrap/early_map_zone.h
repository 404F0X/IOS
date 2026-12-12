#ifndef VM_BOOTSTRAP_EARLY_MAP_ZONE_H
#define VM_BOOTSTRAP_EARLY_MAP_ZONE_H
#include "../ane_ap_notify/mmu_runtime_service_table.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word zone,stats,thread,phase,count,used;
 unsigned status,returned,published;
} early_map_zone_result;
enum {VM_EARLY_MAP_SERIAL_SINGLE_PE=1};
/*8735094 vm_map_init,808A2F8 zone_create_ext (reserved normal zones),
 *8730D08 explicit dispatcher-completion writer,80D4ED8 map-create allocation
 *front-end and8089564 uncached ticket/free-count prefix. All storage/CPU
 *inputs belong to this Bus. Link typed_heap/iomalloc_allocator.c. Unknown flags,
 *callbacks, lock contention, allocator or cramming helpers remain strict.
 *No usable map allocation or stolen-page inventory is supplied. */
int vm_early_map_zone_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,early_map_zone_result*);
#endif
