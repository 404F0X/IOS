#ifndef VM_SPTM_POST_LAYOUT_STATE_H
#define VM_SPTM_POST_LAYOUT_STATE_H
#include "sptm_boot_post_ctrr.h"
#include "sptm_boot_layout_entry.h"
#include "sptm_boot_allocate.h"
typedef struct {
 service_table_call pending;
 mapper_word stop,missing,width;
 unsigned status,stage;
 sptm_boot_post_ctrr_result post;
 sptm_boot_layout_entry_result layout;
} sptm_post_layout_state_result;
/* Actual74EFC ->74F8C BL88770 ->88A78 on one caller/Bus. Unknown
 * volatile outputs of the descriptor/query closures stay unknown. */
int vm_sptm_post_layout_state_at_reference(const mapper_bus*,mapper_word,
 mapper_word,const sptm_boot_allocate_state*,unsigned,
 service_table_invoke_fn,void*,sptm_post_layout_state_result*,
 sptm_boot_allocate_state*);
#endif
