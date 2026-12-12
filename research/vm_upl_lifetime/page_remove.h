#ifndef VM_UPL_PAGE_REMOVE_H
#define VM_UPL_PAGE_REMOVE_H
#include "page_lookup.h"
typedef struct {
 service_table_call pending;
 mapper_word stop,missing,width,reads,writes,actions,page,object,offset;
 mapper_word hash,bucket,lock,thread,next,previous;
 unsigned status,returned,unhashed,unlisted;
} vm_page_remove_result;
/*810A9F8(page,remove_from_hash), or810AE7C(page) list-only helper.
 * Caller holds object lock. Profile1 explicitly serializes CASA/LDADD.
 * Same-Bus ownership/packed list/hash/CPU state are consumed, not supplied
 * as completed removal output. Normal return is void. */
int vm_page_remove_reference(const mapper_bus*,mapper_word entry,
 mapper_word page,mapper_word remove_from_hash,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,vm_page_remove_result*);
#endif
