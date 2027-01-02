#ifndef VM_SPTM_BOOT_RESTRICT_H
#define VM_SPTM_BOOT_RESTRICT_H
#include "macho_query.h"
typedef struct {
 mapper_word x[31],known_mask,sp,nzcv;
 unsigned sp_known,nzcv_known;
} sptm_boot_restrict_state;
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word pages,cleared,reference_updates,leaf_calls,leaf_slot;
 mapper_word metadata,old_reference,new_reference;
 unsigned status,returned;
} sptm_boot_restrict_result;
/* Actual8789C: X0 virtual start, W1 pages. Action11 is strict unless the
 * caller admits the named instruction: LDADDH87918 or a real barrier.
 * Admitted LDADDH uses serialized Normal-RAM Bus read/write halfword beats. */
int vm_sptm_boot_restrict_state_at_reference(const mapper_bus*,mapper_word image_base,
 mapper_word entry,const sptm_boot_restrict_state*,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,sptm_boot_restrict_result*,
 sptm_boot_restrict_state*);
#endif
