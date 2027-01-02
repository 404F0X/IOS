#ifndef VM_SPTM_MAIN_SOURCE_ORDERING_H
#define VM_SPTM_MAIN_SOURCE_ORDERING_H
#include "sptm_boot_allocate.h"
typedef struct {
 mapper_word stop,missing,width,reads,actions,barriers_completed;
 mapper_word current_ttbr0,produced_ttbr0;
 unsigned status;
} sptm_main_source_ordering_result;
/* Actual89384 tail, retaining the active88770 frame. Unknown context writes
 * are reported through the architecture Bus before execution. */
int vm_sptm_main_source_ordering_at_reference(const mapper_bus*,mapper_word,
 mapper_word,const sptm_boot_allocate_state*,sptm_main_source_ordering_result*,
 sptm_boot_allocate_state*);
#endif
