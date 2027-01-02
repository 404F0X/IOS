#ifndef ANE_RUNTIME_MAILBOX_CONTROLLER_H
#define ANE_RUNTIME_MAILBOX_CONTROLLER_H
#include "mmu_runtime_irq_registration.h"

typedef struct {
    mapper_word pc,target,arguments[4],defined_argument_mask,return_pc;
} mailbox_call;
typedef struct {
    mapper_word value,stop,missing,width;
    unsigned status,returned;
} mailbox_callee_result;
typedef int (*mailbox_invoke_fn)(void *,const mailbox_call *,mailbox_callee_result *);
typedef struct {
    irq_controller_result services;
    irq_registration_result irq;
    mailbox_call pending;
    mapper_word value,stop,missing,width,daif,mapper_calls,irq_calls,irq_allocations,invokes;
    unsigned status,returned;
} mailbox_controller_result;
/* Actual command1 only. entry is97B84,98124,or98480 (the shutdown method).
 * X0 is the receiver and X30 the enclosing method's return PC. stop_before is an
 * optional code-binding boundary (98124/98280), never an entry selector or a
 * callee result service. In particular entry98280 is rejected.
 * Unknown external methods stop with status4 unless invoke actually executes
 * them. The mapper, standard IRQ registration and enable are direct C calls.
 * No NativeFrame binary layout or CPU-register reconstruction is claimed. */
int runtime_mailbox_controller(const mapper_bus *,const mapper_word registers[31],
    mapper_word entry,mapper_word ttbr,mapper_word daif,mapper_word stop_before,
    mailbox_invoke_fn,void *,mailbox_controller_result *);
typedef struct {
    mailbox_controller_result chain;
    irq_registration_result retained_enable;
    irq_enable_frame caller_frame;
} mailbox_resume_result;
/* Resume exactly retained97ACC with real LR981C8 or981F8. The existing IRQ
 * instruction adapter updates frame through its actual RET; caller_frame is
 * that precise caller GPR/SP/NZCV snapshot. Then the source-level C continuation
 * executes only the actual LR onward using retained X19 as receiver. Subsequent
 * callee strict state is in chain (not a fabricated whole-CPU Frame). */
int runtime_mailbox_controller_resume97acc(const mapper_bus *,irq_enable_frame *,
    mapper_word ttbr,mapper_word daif,mailbox_invoke_fn,void *,mailbox_resume_result *);
#endif
