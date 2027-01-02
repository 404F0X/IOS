#ifndef ANE_RUNTIME_CHANNEL_IRQ_H
#define ANE_RUNTIME_CHANNEL_IRQ_H
#include "mmu_runtime_environment_hooks.h"
typedef struct {
    environment_hook_result hooks;
    mapper_word manager,source,slot,record,value,stop,missing,width,daif,reads,writes,actions;
    unsigned status,returned;
} channel_irq_result;
/*27D88 CISRManager registration. Original X0..5 are explicit parameters.
 * Real94660/946C4 IRQ/accounting algorithms use this Bus's bank and clock.
 * No free descriptor, callback result, RAM or architecture input is supplied.
 * profile1 is the existing serialized single-PE function-effects ABI. */
int runtime_channel_irq_reference(const mapper_bus *,mapper_word entry,
    const mapper_word registers[31],mapper_word caller_return,mapper_word daif,
    unsigned profile,service_table_invoke_fn,void *,channel_irq_result *);
#endif
