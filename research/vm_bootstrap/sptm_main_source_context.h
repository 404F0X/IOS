#ifndef VM_SPTM_MAIN_SOURCE_CONTEXT_H
#define VM_SPTM_MAIN_SOURCE_CONTEXT_H
#include "sptm_boot_allocate.h"
typedef struct {
 mapper_word stop,missing,width,reads,actions,root0,root1;
 unsigned status;
} sptm_main_source_context_result;
int vm_sptm_main_source_context_at_reference(const mapper_bus*,mapper_word,
 mapper_word,const sptm_boot_allocate_state*,sptm_main_source_context_result*,
 sptm_boot_allocate_state*);
#endif
