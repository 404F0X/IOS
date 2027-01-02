#ifndef VM_SPTM_BOOT_LAYOUT_WORKSPACE_H
#define VM_SPTM_BOOT_LAYOUT_WORKSPACE_H
#include "sptm_boot_layout_entry.h"

typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word metadata_virtual,metadata_physical,metadata_bytes;
 mapper_word descriptor_pages,metadata_pages,workspace_pages;
 unsigned status,returned;
} sptm_boot_layout_workspace_result;

/* Continue the still-live88770 frame at88A78 to the first allocator BL88D1C.
 * Input CPU and all memory must belong to the same recipient as layout entry.
 * The enclosing function remains active; output x0..2 are allocator arguments.
 * Profile8 executes actual nested helper PAuth; no workspace inputs are inferred.
 */
int vm_sptm_boot_layout_workspace_state_at_reference(const mapper_bus*,
 mapper_word image_base,mapper_word entry,
 const sptm_boot_layout_entry_state*,unsigned profile,
 service_table_invoke_fn,void*,sptm_boot_layout_workspace_result*,
 sptm_boot_layout_entry_state*);
#endif
