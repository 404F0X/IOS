#ifndef RECOVERED_ALLOCATOR_HASH_PRODUCER_H
#define RECOVERED_ALLOCATOR_HASH_PRODUCER_H
#include "iomalloc_allocator.h"
typedef struct {
 mapper_word value,stop,missing,width,reads,writes,actions,calls;
 mapper_word heap,selected_parent,hash;
 service_table_call pending;
 unsigned status,returned;
} allocator_hash_producer_result;
/* Full target VAs. Entries872FACC kheap_startup_init /872F9C4 var init;
 * explicit interior ABIs872FA24 after permanent stats allocation,
 * 872FA88 after early_random (X0), X19=current heap, X20=selected parent.
 * caller_return is the actual caller LR, explicitly supplied for interiors.
 * Each input uses this Bus's metadata only. No default entropy, CPU, stats,
 * zone start or allocation success. Actual unknown calls are strict invoke.
 * The permanent allocator's already-bound prefix reaches its real MRS before
 * stopping if no whole allocator implementation is supplied through invoke.
 * Function ABI covers persistent effects, excluding private stack scratch.
 */
int allocator_hash_producer_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word caller_return,
 service_table_invoke_fn,void*,allocator_hash_producer_result*);
#endif
