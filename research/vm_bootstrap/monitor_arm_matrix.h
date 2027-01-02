#ifndef VM_MONITOR_ARM_MATRIX_H
#define VM_MONITOR_ARM_MATRIX_H
#include "monitor_arm_timer.h"

/* Read availability is separate from the value. Neither source advertises
 * native CPU state. Apple writes and SME-only writes use explicit recorders. */
enum vm_matrix_input {
    VM_MATRIX_AMXIDR=1, VM_MATRIX_MPIDR=2, VM_MATRIX_ACTLR=4,
    VM_MATRIX_PFR1=8, VM_MATRIX_CPACR=16, VM_MATRIX_APPLE_WRITES=32,
    VM_MATRIX_SME_WRITES=64
};
typedef struct {
    uint64_t amxidr,mpidr,actlr,pfr1,cpacr;
    unsigned supplied;
} vm_monitor_matrix_input;

typedef struct {
    vm_monitor_timer_action actions[16];
    uint64_t stop,missing,sp,boot,actlr_after,cpacr_after;
    unsigned action_count,amx_level,amx_second,amx_published,returned;
    unsigned option_present,enable_sme,sme_field,sme_published,completed;
    int status;
} vm_monitor_matrix_result;

/* Boot CPU only. 1 = first unavailable operation, 2 = diagnostic branch.
 * Emitted writes denote operands, never readbacks of hardware effects. */
int vm_monitor_arm_matrix(const vm_monitor_timer_result *,const vm_monitor_pe_result *,
                          const vm_monitor_boot_recipient_result *,const vm_monitor_matrix_input *,
                          vm_monitor_matrix_result *);
#endif
