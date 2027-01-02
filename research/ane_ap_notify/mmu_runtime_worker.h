#ifndef ANE_MMU_RUNTIME_WORKER_H
#define ANE_MMU_RUNTIME_WORKER_H
#include "mmu_runtime_thread_svc.h"
typedef struct {
    thread_svc_frame frame;
    mapper_word receiver,thread,stop,missing,width,reads,writes,actions;
    unsigned status,completed;
} worker_result;
/* Same-Bus9C254 trampoline -> A3D18 service worker -> command7's real
 * registry lock/lookup. Includes its clock/accounting helpers. Registers and
 * ordinary stack traffic are preserved at a strict missing read/write/action.
 * status1=read,2=write,3=architecture,4=unimplemented original code boundary.
 * No CPU bank, counter, allocation, callee return or RAM is supplied by C.
 * Entry94644 with LR94700 resumes the actual registry-unlock clock read,
 * performs timing/IRQ restoration and command7's field publication, and
 * reaches the actual A3FC4 pending-state transition boundary. The original
 * first-run input stops earlier at its second CNTPCT read94644.
 * A3F24 continuation and command6/state2/ready-unlink/request logic are
 * statically prepared; their own current-reset target has not occurred.
 */
int runtime_worker_reference(const mapper_bus *,const thread_svc_frame *,worker_result *);
#endif
