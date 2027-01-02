#ifndef VM_SPTM_BOOT_IMAGE_DESCRIPTORS_H
#define VM_SPTM_BOOT_IMAGE_DESCRIPTORS_H
#include "macho_query.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word required_queries,optional_queries,appended,skipped,count,descriptor;
 unsigned status,returned;
} sptm_boot_image_descriptors_result;

/* Complete descriptor-production phase73B4C..74664 in the73638 main caller.
 * Status0/stop74664 is an internal boundary, not a function return.
 * Profile7: inactive PAuth, opaque returns, serialized software memory.
 * Node/wrapper, phase/count, BootKC-bx kind byte and original caller SP/FP
 * are upstream inputs; the preceding73914 range/order checks are separate.
 */
int vm_sptm_boot_image_descriptors_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,sptm_boot_image_descriptors_result*);
int vm_sptm_boot_image_descriptors_at_reference(const mapper_bus*,
 mapper_word image_base,mapper_word entry,const mapper_word registers[31],
 mapper_word sp,mapper_word return_pc,unsigned profile,service_table_invoke_fn,
 void*,sptm_boot_image_descriptors_result*);
/* Successful internal-boundary state. Volatile registers outside the mask
 * remain unknown; old Result and entry point layouts remain unchanged. */
typedef struct {
 mapper_word x[31],defined_mask,sp,nzcv,signed_lr;
 unsigned nzcv_known;
} sptm_boot_image_descriptors_state;
int vm_sptm_boot_image_descriptors_state_at_reference(const mapper_bus*,
 mapper_word image_base,mapper_word entry,const mapper_word registers[31],
 mapper_word sp,mapper_word return_pc,unsigned profile,service_table_invoke_fn,
 void*,sptm_boot_image_descriptors_result*,sptm_boot_image_descriptors_state*);
#endif
