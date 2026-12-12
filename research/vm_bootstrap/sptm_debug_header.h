#ifndef VM_SPTM_DEBUG_HEADER_H
#define VM_SPTM_DEBUG_HEADER_H
#include "macho_query.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word header,args,images_published;
 unsigned status,returned;
} sptm_debug_header_result;
enum { SPTM_HELPER_PACIBSP=17, SPTM_HELPER_RETAB=18 };
/* Explicit image base for relocated code/data. Profile8 executes the real
 * helper PACIBSP and RETAB through actions17/18: operand=LR, *out initially
 * caller SP; the provider returns signed LR / authenticated branch PC.
 * Profile7 retains its established opaque-return function ABI. */
int vm_sptm_debug_header_at_reference(const mapper_bus*,mapper_word image_base,
 mapper_word entry,const mapper_word registers[31],mapper_word sp,
 mapper_word return_pc,unsigned profile,service_table_invoke_fn,void*,
 sptm_debug_header_result*);
int vm_sptm_debug_header_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,sptm_debug_header_result*);
#endif
