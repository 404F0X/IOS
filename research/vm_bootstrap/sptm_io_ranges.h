#ifndef VM_SPTM_IO_RANGES_H
#define VM_SPTM_IO_RANGES_H
#include "macho_query.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word source,source_bytes,io_ranges,io_count;
 unsigned status,returned;
} sptm_io_ranges_result;
int vm_sptm_io_ranges_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,sptm_io_ranges_result*);
#endif
