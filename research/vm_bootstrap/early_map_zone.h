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
typedef int (*early_map_zone_auth_fn)(void*,mapper_word pc,uint32_t word,
 mapper_word pointer,mapper_word modifier,mapper_word *value);
typedef struct {void *opaque;early_map_zone_auth_fn authenticate;} early_map_zone_pauth;
/*8735094 vm_map_init,808A2F8 zone_create_ext (reserved normal zones),
 *8730D08 explicit dispatcher-completion writer,80D4ED8 map-create allocation
 *front-end and8089564 uncached ticket/free-count prefix. All storage/CPU
 *inputs belong to this Bus. Link typed_heap/iomalloc_allocator.c. Unknown flags,
 *callbacks, lock contention, allocator or cramming helpers remain strict.
 *No usable map allocation or stolen-page inventory is supplied. */
int vm_early_map_zone_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,early_map_zone_result*);
/* Additional real 808A8B8 resume consumes saved W8 phase/X20..X27, without
 * repeating the phase read. NULL PAC keeps the true BLRAA strict boundary.
 * Callback pointers are loaded from this Bus; authentication must validate
 * its supplied pointer with the actual full block+10 modifier. */
int vm_early_map_zone_pauth_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,mapper_word return_pc,
 const early_map_zone_pauth*,unsigned profile,service_table_invoke_fn,void*,
 early_map_zone_result*);
#endif
