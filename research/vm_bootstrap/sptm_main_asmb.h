#ifndef VM_SPTM_MAIN_ASMB_H
#define VM_SPTM_MAIN_ASMB_H
#include "macho_query.h"
typedef struct {
 service_table_call pending;
 mapper_word x[31],known_mask,sp,nzcv,pc;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word node,property,property_size,asmb_enabled;
 unsigned status,returned,sp_known,nzcv_known;
} sptm_main_asmb_result;
/* Main's internal736F4 block. Input x[31] and SP are explicitly declared
 * function-ABI values. After a helper, known_mask retains preserved registers
 * and independently produced values; caller-saved incidental temps are unknown.
 * On an internal helper fault, SP/NZCV are unknown, as signalled by *_known.
 * The normal boundary73878 is not a return from main. */
int vm_sptm_main_asmb_at_reference(const mapper_bus*,mapper_word image_base,
 mapper_word entry,const mapper_word x[31],mapper_word sp,mapper_word nzcv,
 unsigned profile,service_table_invoke_fn,void*,sptm_main_asmb_result*);
#endif
