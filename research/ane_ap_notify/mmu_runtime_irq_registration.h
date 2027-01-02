#ifndef ANE_RUNTIME_IRQ_REGISTRATION_H
#define ANE_RUNTIME_IRQ_REGISTRATION_H
#include "mmu_runtime_irq_controller.h"
typedef struct {
    irq_controller_result services;
    mapper_word value,stop,missing,width,daif,normalized_irq;
    mapper_word payload,context_payload,bucket,entry,lookups,inserted,updated,frees;
    unsigned status,returned;
} irq_registration_result;
/* 97784 receiver/encodedIRQ/handler/context; all four arguments are defined.
 * return_pc is the actual caller's LR (9449C for the current timer). The
 * caller's own read/write/action callbacks and explicit DAIF are mandatory.
 * Value is native W0 only when returned=1; all strict failures retain the
 * internal PC/address/width. No lookup/allocation return service is used. */
int runtime_irq_registration(const mapper_bus *,const mapper_word arguments[4],
    mapper_word daif,mapper_word return_pc,irq_registration_result *);
/* Actual976B8 has only X0..X2 defined. It reads Device status before issuing
 * the mask write; an earlier write-only admission supplies no readback. */
int runtime_irq_enable(const mapper_bus *,const mapper_word arguments[3],
    mapper_word daif,mapper_word return_pc,irq_registration_result *);
/* Explicit general-register view of the saved97ACC native Frame. SIMD,
 * system-register banks and diagnostics remain owned by the caller. This is
 * a named field transport, not a claim of binary NativeFrame compatibility. */
typedef struct {mapper_word x[31],sp,pc,nzcv;} irq_enable_frame;
/* Retires only97ACC..97B00. Missing reads leave this Frame untouched; a
 * missing store preserves the completed read/TST/CSET and stops at97AE8. */
int runtime_irq_enable_resume97acc(const mapper_bus *,irq_enable_frame *,
    irq_registration_result *);
#endif
