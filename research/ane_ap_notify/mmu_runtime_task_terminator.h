#ifndef ANE_MMU_RUNTIME_TASK_TERMINATOR_H
#define ANE_MMU_RUNTIME_TASK_TERMINATOR_H
#include "mmu_runtime_worker.h"
typedef worker_result task_terminator_result;
/* Current-Bus9C254 trampoline ->9DD6C task-cleanup worker, real once/TLS
 * registration and the first event wait. Reuses the existing full-Frame
 * IRQ/accounting/registry-lock/ready-remove/scheduler-request algorithms.
 * All stack/RAM/banks/counters are supplied by this Bus. No old bootstrap
 * state, wait return or callback result is supplied. Entry9DD6C also works
 * with that method's actual call Frame. status1/2/3/4 means missing
 * read/write/architecture-or-SVC/unsupported original branch.
 * At the real pending SVC: stop9B764,missingD4000001,width4,completed1.
 * A signalled event's subsequent callback processing remains strict9DE18.
 * Link this.c alone; worker.c's reusable code has a private entry name.
 */
int runtime_task_terminator_reference(const mapper_bus *,const thread_svc_frame *,task_terminator_result *);
#endif
