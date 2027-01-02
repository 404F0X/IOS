#ifndef VM_ARM_VM_HANDOFF_H
#define VM_ARM_VM_HANDOFF_H
#include "../ane_ap_notify/mmu_runtime_service_table.h"

typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word mem_size,physmap_base,physmap_end,avail_start,avail_end;
 mapper_word root_pa,root_va;
 unsigned status,returned,reached_layout;
} arm_vm_handoff_result;

/* Actual arm_init copy/publication and arm_vm_init physical-boundary prefix.
 * Explicit component inputs do not admit native BootArgs or DRAM inventory.
 * The latter entry stops before the actual Mach-O layout block8150028.
 */
int vm_arm_vm_handoff_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,arm_vm_handoff_result*);
#endif
