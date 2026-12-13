#ifndef VM_SPTM_BOOT_LAYOUT_INVENTORY_H
#define VM_SPTM_BOOT_LAYOUT_INVENTORY_H
#include "sptm_boot_allocate.h"

typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word sparse,root,second_root,pool2_begin,pool2_end;
 mapper_word allocation_calls,freelist_nodes,cleared_records;
 unsigned status,returned;
} sptm_boot_layout_inventory_result;

/* Continue the active88770 frame after its first allocation,88D20..88F14.
 * Input and all child allocations belong to the same live recipient.
 * The enclosing function remains active at the output boundary.
 */
int vm_sptm_boot_layout_inventory_state_at_reference(const mapper_bus*,
 mapper_word image_base,mapper_word entry,const sptm_boot_allocate_state*,
 unsigned profile,service_table_invoke_fn,void*,
 sptm_boot_layout_inventory_result*,sptm_boot_allocate_state*);
#endif
