#ifndef VM_SPTM_BOOT_LAYOUT_REGIONS_H
#define VM_SPTM_BOOT_LAYOUT_REGIONS_H
#include "sptm_boot_allocate.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions,rows;
 unsigned status,returned;
} sptm_boot_layout_regions_result;
int vm_sptm_boot_layout_regions_state_at_reference(const mapper_bus*,
 mapper_word image_base,mapper_word entry,const sptm_boot_allocate_state*,
 unsigned profile,service_table_invoke_fn,void*,
 sptm_boot_layout_regions_result*,sptm_boot_allocate_state*);
#endif
