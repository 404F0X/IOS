#ifndef ANE_MMU_RUNTIME_CHANNEL_CALLBACKS_H
#define ANE_MMU_RUNTIME_CHANNEL_CALLBACKS_H
#include "mmu_runtime_device_mapper.h"
typedef struct {
    mapper_word arguments[8];
    mapper_word value,stop,missing,width,writes;
    unsigned status,returned;
} channel_callbacks_result;
/* Entry7314 is the actual argument-production fragment of72F4, ending7370.
 * Entry3C03C takes the caller's X0..X7 and returns at caller_return. Seven
 * argument registers are consumed; the eighth stored slot is compiled XZR,
 * not X7. The original caller preserves X7 separately in X21.
 * Private GPR preserves are outside this RAM ABI. All eight table stores
 * retain original PCs/order; absent writable storage is a strict failure.
 * No allocation, shared-buffer backing, IRQ, flush or hardware input exists.
 */
int runtime_channel_callbacks_reference(const mapper_bus *,mapper_word entry,
    const mapper_word arguments[8],mapper_word caller_return,
    channel_callbacks_result *);
#endif
