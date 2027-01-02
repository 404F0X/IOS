#ifndef ANE_MMU_RUNTIME_ARCH_TIMER_H
#define ANE_MMU_RUNTIME_ARCH_TIMER_H
#include "mmu_runtime_timer.h"

enum arch_timer_action {
    ARCH_TIMER_WRITE_CNTP_CTL=1,
    ARCH_TIMER_DSB_SY=2
};
/* Return1 only after the architectural event is accepted by the caller's
 * domain. No CNTP_CTL readback or ISTATUS value is inferred from a write. */
typedef int (*arch_timer_action_fn)(void *,timer_word pc,unsigned kind,
                                    timer_word value);
typedef struct {
    timer_word pc,target,arguments[4],defined_argument_mask,return_pc;
} arch_timer_call;
typedef struct {
    timer_word value,stop,missing,width;
    unsigned status,returned;
} arch_timer_callee_result;
/* Only arguments whose mask bit is set are defined by this callsite.
 * Return1 with returned=1 after executing a real callee implementation.
 * Return0 for an unimplemented/paused callee and fill its strict result when
 * available. Replaying a recorded callee return/write is outside this ABI. */
typedef int (*arch_timer_invoke_fn)(void *,const arch_timer_call *,
                                    arch_timer_callee_result *);
enum arch_timer_status {
    ARCH_TIMER_RETURNED=0,ARCH_TIMER_MISSING_READ=1,
    ARCH_TIMER_MISSING_WRITE=2,ARCH_TIMER_MISSING_ARCH=3,
    ARCH_TIMER_MISSING_ACTION=4,ARCH_TIMER_PENDING_CALLEE=5,
    ARCH_TIMER_UNSUPPORTED=6,ARCH_TIMER_INVALID_ARGUMENT=7
};
typedef struct {
    timer_word value,stop,missing,width,reads,writes,frequency_reads,actions,calls;
    arch_timer_call call;
    arch_timer_callee_result callee;
    unsigned status,returned;
} arch_timer_result;

/* Actual94358 command1, including its self command3d, CNTP disable/DSB,
 * and the single/two-IRQ registration control flow. Input is the actual
 * method's31-GPR entry bank; X0=receiver, W1=1, X30=caller return.
 * C models nonstack RAM, explicit architecture events and call ABI values.
 * IRQ method bodies use invoke, or stop at their real target entry. */
int runtime_arch_timer_reference(const timer_word registers[31],
                                  timer_read_fn read,timer_write_fn write,
                                  timer_arch_fn architecture,
                                  arch_timer_action_fn action,
                                  arch_timer_invoke_fn invoke,void *opaque,
                                  arch_timer_result *result);
#endif
