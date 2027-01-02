#ifndef VM_LIBSPTM_INITIALIZE_H
#define VM_LIBSPTM_INITIALIZE_H
#include "macho_query.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 unsigned status,returned;
} libsptm_initialize_result;
/* At 87268B0 X0 is SPTMArgs+D0. At the 814F824 call site X20 is the
 * SPTMArgs copy; the two caller instructions supply X0 and the return PC. */
int vm_libsptm_initialize_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,libsptm_initialize_result*);
#endif
