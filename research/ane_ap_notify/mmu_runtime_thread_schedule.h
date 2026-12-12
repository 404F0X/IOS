#ifndef ANE_MMU_RUNTIME_THREAD_SCHEDULE_H
#define ANE_MMU_RUNTIME_THREAD_SCHEDULE_H
#include "mmu_runtime_device_mapper.h"
typedef struct {
    mapper_word x[31],sp,pc,nzcv;
    unsigned char q[512];
} thread_schedule_frame;
typedef struct {
    thread_schedule_frame frame;
    mapper_word stop,missing,width,reads,writes,actions,daif;
    mapper_word previous_thread,selected_thread,selected_context,selector_changed;
    mapper_word counter_reads;
    unsigned status,completed;
} thread_schedule_result;
/* Current-Bus92C70, actual SVC exception class X19=15hex and return mode
 * X20=0. Execute947EC selector, real event accounting, current publication
 * and92C90 context restore. Stop before92D60 ERET. The current Bus owns all
 * objects/contexts, architecture profiles and finite counter observations.
 * Memory/action callbacks must be strict and commit no change on failure.
 * Reads/writes carry their original PC and preserve ordinary access order;
 * paired/vector loads are expressed as consecutive <=8-byte scalar beats.
 * Private C call-stack stores are outside this function-ABI model; output
 * Frame is fully predicted from the selected real context and caller SP.
 * Frame is complete when completed=1. A strict stop retains the input Frame
 * and exposes its exact boundary separately; it is not a partial CPU runner.
 * status1/2: missing read/write;3: missing architecture;4: unsupported actual
 * callee/branch. Earlier successful operations remain committed on a stop.
 * No exception delivery, ERET, native IRQ or foreign CPU/context is supplied.
 * The selected system-thread9C49C callback executes the real9CB84 deadline
 * conversion/lock/list insertion and9C968 first timer configuration. Its
 * current same-rate clock branch programs944C8 CNTP_TVAL/CTL with actual
 * MSR/DSB callbacks. Missing counter observations stay strict; the unequal
 * clock9E098 transport branch is an explicit unresolved original boundary.
 */
int runtime_thread_schedule_reference(const mapper_bus *,
    const thread_schedule_frame *,mapper_word daif,thread_schedule_result *);
#endif
