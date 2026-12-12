#ifndef VM_UPL_PAGE_INSERT_H
#define VM_UPL_PAGE_INSERT_H
#include "page_lookup.h"
typedef struct {
 service_table_call pending;
 mapper_word stop,missing,width,reads,writes,actions,page,object,offset;
 mapper_word hash,bucket,lock,thread,packed;
 unsigned status,returned,hashed,listed;
} vm_page_insert_result;
/*8107F68 vm_page_insert_internal, caller owns object lock. X0..7 and the
 * ninth argument at incoming SP are genuine inputs. Explicit profile1 is
 * the serialized single-PE CASA/LDADD transaction contract, never CPU stock.
 * Wired/cache/ledger/slow locks remain their real strict code boundaries. */
int vm_page_insert_reference(const mapper_bus*,const mapper_word registers[31],
 mapper_word sp,mapper_word return_pc,unsigned atomic_profile,
 service_table_invoke_fn,void*,vm_page_insert_result*);
#endif
