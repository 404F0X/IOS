#ifndef VM_UPL_PAGE_LOOKUP_H
#define VM_UPL_PAGE_LOOKUP_H
#include "error_completion.h"

typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word object,offset,page,bucket,lock,thread,hash,packed;
 unsigned status,returned;
} vm_page_lookup_result;
/* Target810B0B0. Caller holds the object lock. Profile1 is a serialized
 * single-PE LSE/PAuth-inactive software CPU contract; profile0 stops at the
 * original CASA. PAuth-active/native offset stripping is not this ABI.
 * All packed links, hash globals, spinlock/thread state belong to this Bus.
 * Missing inventory remains a read fault, not a lookup miss. */
int vm_page_lookup_reference(const mapper_bus*,mapper_word object,
 mapper_word offset,mapper_word return_pc,unsigned atomic_profile,
 service_table_invoke_fn,void*,vm_page_lookup_result*);
#endif
