#ifndef VM_SPTM_IO_RANGES_H
#define VM_SPTM_IO_RANGES_H
#include "macho_query.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word source,source_bytes,io_ranges,io_count;
 unsigned status,returned;
} sptm_io_ranges_result;
/* Same explicit-base and profile8 signing/return contract as debug_header.
 * Base also rebases all nested DT helper calls; no pointer values or raw
 * descriptor words are guessed or generically rewritten. */
int vm_sptm_io_ranges_at_reference(const mapper_bus*,mapper_word image_base,
 mapper_word entry,const mapper_word registers[31],mapper_word sp,
 mapper_word return_pc,unsigned profile,service_table_invoke_fn,void*,
 sptm_io_ranges_result*);
int vm_sptm_io_ranges_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,sptm_io_ranges_result*);
#endif
