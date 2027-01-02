#ifndef SPTM_TXM_PANIC_STATE_H
#define SPTM_TXM_PANIC_STATE_H
#include <stddef.h>
#include <stdint.h>

/* T8132 / 21G101. Relative to the pointer read from TPIDR_GL2.
 * Produced by 60af8..60b48 and consumed by the FE service at 619d0..619f4.
 * Register names follow the fixed m1n1 cpu_regs.h referenced in README.md.
 */
#define SPTM_TXM_SAVED_ENVIRONMENT_OFFSET UINT64_C(0x960)
struct sptm_txm_saved_environment {
    uint64_t sprr_perm_el0;
    uint64_t mdscr_el1;
    uint64_t agtcntrdir_el1;
    uint64_t apctl_el1;
    uint64_t sctlr_el1;
};
_Static_assert(sizeof(struct sptm_txm_saved_environment) == 0x28, "target environment extent");
_Static_assert(offsetof(struct sptm_txm_saved_environment, apctl_el1) == 0x18, "target APCTL slot");
_Static_assert(offsetof(struct sptm_txm_saved_environment, sctlr_el1) == 0x20, "target SCTLR slot");
#endif
