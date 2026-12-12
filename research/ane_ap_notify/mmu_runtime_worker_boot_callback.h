#ifndef ANE_MMU_RUNTIME_WORKER_BOOT_CALLBACK_H
#define ANE_MMU_RUNTIME_WORKER_BOOT_CALLBACK_H
#include <stdint.h>

typedef struct {
    uint64_t value,stop,missing,width,nzcv;
    unsigned status,returned;
} worker_boot_callback_result;

/* 8830's real function ABI: arguments = receiver, old, new, flag.
 * new != 8 executes the entire CMP/B.NE/RET path, preserving all GPRs,
 * SP, SIMD, memory and architecture state except the returned 4-bit NZCV.
 * new == 8 is unresolved at BL 8840 -> 95A3C (status4); no stack-frame
 * continuation is claimed for that unsupported branch.
 */
int runtime_worker_boot_callback_reference(uint64_t entry,
    const uint64_t arguments[4],uint64_t return_pc,
    worker_boot_callback_result *result);
#endif
