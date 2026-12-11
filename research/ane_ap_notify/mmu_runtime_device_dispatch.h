#ifndef ANE_MMU_RUNTIME_DEVICE_DISPATCH_H
#define ANE_MMU_RUNTIME_DEVICE_DISPATCH_H
#include "mmu_runtime_device.h"

/* Only the still-external 9CD18 mapping callee requires invoke. Its inputs
 * are actual X0..X3; an absent service stops at the callee entry, without
 * assigning a return value. This interface never infers PA -> VA success. */
typedef int (*device_dispatch_invoke_fn)(void *opaque, device_word call_pc,
    device_word target, const device_word arguments[4], device_word *returned);
typedef struct {
    device_word value, stop, missing, missing_size, reads, writes, invokes;
    unsigned status; /* existing device_status; 5=missing invoke,6=unknown branch */
} device_dispatch_result;

/* Full 99D70 dispatcher, including 96BA8 base initialization and 99E60 apply.
 * registers supplies X0 receiver, W1 command, X2/X3 arguments and X30 return.
 * Result covers method return/status and semantic accesses. Caller stack,
 * callee-save spill traffic and scratch-register outputs are not emulated.
 * All prior writes survive a strict stop. Unknown Device reads are never 0. */
int runtime_device_dispatch_reference(const device_word registers[31],
    device_read_fn read, device_write_fn write,
    device_dispatch_invoke_fn invoke, void *opaque,
    device_dispatch_result *result);
#endif
