#ifndef VM_BOOTSTRAP_EARLY_MAP_INVENTORY_H
#define VM_BOOTSTRAP_EARLY_MAP_INVENTORY_H
#include "../ane_ap_notify/mmu_runtime_service_table.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word map_data,map_size,entry_data,entry_size,holes_data,holes_size;
 mapper_word metadata,bits_base,zone,pages;
 unsigned status,returned;
} early_map_inventory_result;
/* Target21G93:
 * 873539C: complete vm_map_steal_memory, including real zba_init_chunk.
 * 8731890: zone_cram_early; large bzero preserves unknown DC ZVA at7FC0C48.
 * Cold __init/C storage is an explicit earlier-ancestor input. No physical
 * memory, map, zone element, CPU cache geometry or callee success is supplied.
 * The caller owns every byte and the retained constructor/caller stacks.
 * These are void methods: value is not an ABI return value. Use the produced
 * map/entry/holes fields. Small bzero paths remain an explicit callee boundary. */
int vm_early_map_inventory_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word return_pc,
 service_table_invoke_fn,void*,early_map_inventory_result*);
#endif
