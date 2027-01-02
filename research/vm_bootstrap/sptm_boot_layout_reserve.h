#ifndef VM_SPTM_BOOT_LAYOUT_RESERVE_H
#define VM_SPTM_BOOT_LAYOUT_RESERVE_H
#include "sptm_boot_allocate.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word reserve_calls,descriptor_pages,protected_pages;
 unsigned status,returned;
} sptm_boot_layout_reserve_result;
/* Active88770 frame88F14..89028. Consume independently produced roots and
 * metadata on the same Bus, retaining the live outer frame at the boundary. */
int vm_sptm_boot_layout_reserve_state_at_reference(const mapper_bus*,
 mapper_word image_base,mapper_word entry,const sptm_boot_allocate_state*,
 unsigned profile,service_table_invoke_fn,void*,
 sptm_boot_layout_reserve_result*,sptm_boot_allocate_state*);
#endif
