#ifndef ANE_CHANNEL_EVENT_H
#define ANE_CHANNEL_EVENT_H
#include "mmu_runtime_worker.h"
/* Actual registered12458 callback prefix. Consume the current object's
 * real vptr/slot28. Its base-class CXXPureVirt target is executed through
 * the actual non-returning9F270 boundary, without successful virtual calls.
 * Other virtual targets retain their exact strict callee boundary. */
int runtime_channel_event_reference(const mapper_bus *,const thread_svc_frame *,worker_result *);
#endif
