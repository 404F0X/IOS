#ifndef VM_SPTM_BOOT_ENTROPY_H
#define VM_SPTM_BOOT_ENTROPY_H
#include "macho_query.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word chosen,seed,seed_size,destination,capacity,copied,cleared;
 unsigned status,returned;
} sptm_boot_entropy_result;
/* Real751F0: x0 property name, x1 capacity, x2 destination; entry binds base.
 * Profile8 uses real actions17/18, nested memmove uses RETAB action19.
 * No full volatile GPR/SIMD result is claimed. All stack accesses are Bus I/O. */
int vm_sptm_boot_entropy_reference(const mapper_bus*,mapper_word entry,
 const mapper_word x[31],mapper_word sp,mapper_word return_pc,unsigned profile,
 service_table_invoke_fn,void*,sptm_boot_entropy_result*);
#endif
