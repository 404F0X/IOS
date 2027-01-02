#ifndef VM_UPL_PAGE_RELEASE_H
#define VM_UPL_PAGE_RELEASE_H
#include "delayed_queue.h"
typedef struct {
 service_table_call pending;
 upl_delayed_queue_result memorystatus;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word page,thread,lock,head,packed,color,free_count,available;
 unsigned status,returned,enqueued,unlocked;
} vm_page_release_result;
/* Real810736C vm_page_release(page,page_queues_locked). Caller supplies a
 * prepared unowned page and this Bus's free-queue/compact thread ID state.
 * Profile1 serializes LSE transactions; failed CAS emits the observed same-
 * value write beat exposed by the current Unicorn MAX software oracle.
 * Special low/secluded/realtime and contended ownership stay exact strict
 * boundaries. Ordinary spin-unlock and memorystatus execute real C bodies. */
int vm_page_release_reference(const mapper_bus*,mapper_word page,
 mapper_word page_queues_locked,mapper_word return_pc,unsigned profile,
 service_table_invoke_fn,void*,vm_page_release_result*);
/* Actual802CA00 uncontended ownership/interlock/spin-unlock algorithm.
 * observed is original W2 (the caller's failed CAS value), not a success flag.
 * Both plain-owner and already-spin-owned fast paths execute original writes.
 * Contended/waiter/priority branches retain exact strict PCs/callees. */
int vm_page_release_unlock_reference(const mapper_bus*,mapper_word lock,
 mapper_word thread,mapper_word observed,mapper_word return_pc,unsigned profile,
 service_table_invoke_fn,void*,vm_page_release_result*);
#endif
