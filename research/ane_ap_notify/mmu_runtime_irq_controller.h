#ifndef ANE_RUNTIME_IRQ_CONTROLLER_H
#define ANE_RUNTIME_IRQ_CONTROLLER_H
#include "mmu_runtime_device_mapper.h"
#include "mmu_runtime_heap.h"
typedef struct {
    mapper_result mapper;
    heap_result heap;
    mapper_word value,stop,missing,width,daif,reads,writes,allocation_count;
    mapper_word requests[4],allocations[4];
    unsigned status,returned; /* 1=read,2=write,3=action,4=unsupported,5=scope cut */
} irq_controller_result;
/* Actual9739C command1. cut97b04 is an explicit cached comparison boundary:
 * zero executes97B04 as well, nonzero stops before that real callee. */
int runtime_irq_controller(const mapper_bus *,const mapper_word registers[31],
    mapper_word ttbr0,mapper_word daif,unsigned cut97b04,irq_controller_result *);
/* Continue the same constructed object's97B04 apply callee. Input is its
 * actual receiver/mode, not an allocator receipt or a synthetic Device value. */
int runtime_irq_controller_apply(const mapper_bus *,mapper_word receiver,
    uint32_t mode,irq_controller_result *);
/* Saved native97B0C: X8/X9 are the actual already-produced first store
 * operands; SP still points to9739C's live saved FP/LR pair. */
int runtime_irq_controller_resume97b0c(const mapper_bus *,
    const mapper_word registers[31],mapper_word sp,irq_controller_result *);
#endif
