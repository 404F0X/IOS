/* Readable semantic reconstruction; all pointers below are guest addresses. */
#ifndef RECONSTRUCTED_TXM_CONSTRUCTOR_H
#define RECONSTRUCTED_TXM_CONSTRUCTOR_H
#include <stdint.h>

typedef struct {
    void *opaque;
    int (*read)(void *, uint64_t pc, uint64_t address, void *, uint32_t width);
    int (*write)(void *, uint64_t pc, uint64_t address, const void *, uint32_t width);
    /* Execute the actual target callee with this guest SP and X0..X7.
     * The service returns success only when that callee actually returns. */
    int (*call)(void *, uint64_t caller_pc, uint64_t entry, uint64_t sp,
                const uint64_t args[8], uint64_t *result);
    int (*pacia)(void *, uint64_t pc, uint64_t pointer, uint64_t modifier,
                 uint64_t *result);
} txm_constructor_services;

typedef struct {
    uint32_t completed;
    uint64_t boundary_pc;
} txm_constructor_result;

/* Projection of state writes, dependencies and stops. CPU stack-save/register
 * behavior and stack PAC remain the responsibility of the instruction adapter.
 * entry_sp must address the caller's explicit writable guest stack. */
txm_constructor_result txm_constructor_initialize(
    const txm_constructor_services *, uint64_t entry_sp);
txm_constructor_result txm_udid_query(
    const txm_constructor_services *, uint64_t destination, uint64_t entry_sp);
#endif
