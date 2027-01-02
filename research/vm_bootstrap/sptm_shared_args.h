#ifndef VM_SPTM_SHARED_ARGS_H
#define VM_SPTM_SHARED_ARGS_H
#include "macho_query.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word args,shared,io_ranges,io_count,sparse_table,sparse_count;
 mapper_word registers[31],sp;
 unsigned status,returned;
} sptm_shared_args_result;
int vm_sptm_shared_args_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,sptm_shared_args_result*);
#endif
