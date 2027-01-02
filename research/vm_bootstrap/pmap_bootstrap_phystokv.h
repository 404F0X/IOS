#ifndef VM_PMAP_BOOTSTRAP_PHYSTOKV_H
#define VM_PMAP_BOOTSTRAP_PHYSTOKV_H

#include "pmap_bootstrap_dt.h"

typedef struct {
    service_table_call pending;
    mapper_word value, stop, missing, width, reads, writes, actions;
    mapper_word translation_returns, translation_rows;
    mapper_word pp_attr_pa, pp_attr_va, pv_head_pa, pv_head_va;
    mapper_word ptd_root_pa, ptd_root_va, ptd_pages, ptd_bytes;
    mapper_word clear_pa, clear_va, clear_bytes;
    unsigned status, returned, clear_started;
} pmap_bootstrap_phystokv_result;

/* Same active caller at actual libsptm_phystokv@8726C8C. The typed state
 * retains unknown register and stack origins. Translation reads its own raw
 * published inventory, returns through its actual LR, then executes the
 * pmap-data caller and the real zero-entry prefix. Missing storage remains
 * a strict Bus write fault. Resume at 7FC0C20 with the faulting frame and
 * supplied backing to execute large bzero, PTD publication and the first
 * thread-register read. Entry 814CC1C resumes the same outer frame after
 * boot thread publication and enters the per-CPU address conversion.
 * 8726880 resumes at MRS DAIF with the saved call frame. The action bus
 * supplies DAIF read (9), mask (23), AT (24, input X0), ISB (25), PAR
 * read (26), and DAIF restore (27, input X2) on its own CPU bank.
 * 814ED38 consumes the selected row's physical CPU ID. A successful
 * handoff at A8C8CC4 has status 0 and returned 0.
 * The separate 814F984 arm_init entry loads the selected logical ID and
 * publishes master_cpu and BootCpuData.cpu_number. It continues at
 * 814F9A4, also a standalone entry, to publish the boot CPU stacks and
 * CpuDataEntries slot before thread_bootstrap. Action 28 consumes X16
 * and X17 (in/out) and returns the signed stack pointer in the latter.
 * 814F9FC continues with the inline boot thread initialization up to
 * 814FA50. Action 29 receives the source value for a TPIDR write.
 * 7FC5A44 also accepts a standalone machine_set_current_thread call.
 * 814F96C produces the caller's callee-saved denominator in X22.
 * 814FA50 registers and calls the timebase callback through 814FA7C,
 * stopping at 81625E0 for invalid inputs. Action 30 signs the callback
 * pointer (operand X16, modifier in *out, result returned in *out).
 * 814FA7C emits the startup label and enters kernel_debug_early. Action
 * 8 reads TPIDR_EL1 and the counter. The latter can resume at 841B9AC.
 * 814FAB0 calls kernel_startup_bootstrap up to the qsort entry.
 * 8730C20 resumes from its return, restoring the original caller and
 * tail-calling kernel_startup_initialize_upto at 8730C94. This entry
 * and its loop head 8730CC4 load the next record and run startup_log.
 * Action 31 authenticates the function in X8 with modifier X17 in *out
 * and returns the branch target. Only 8730CF4, after the callback's
 * return, advances the cursor and rejoins the loop. 8730E98 runs the
 * ordinary tunable. 8730D20 and 8730D4C prepare the DT calls, and
 * 8730DE8/8730E0C handle short DT values or misses and a boot override.
 * 8730A90 sets the SMR check-in interval using the active RTC divisor.
 * 872CE18 adjusts one per-CPU pointer using TPIDR_EL1, 8052C14
 * initializes the kernel stack size and masks, and 872CEB0 scans
 * the kernel load commands and enters snprintf with the UUID bytes.
 * 8497994 prepares _doprnt, 84979DC terminates its output and returns
 * to panic_init at 872CF1C. The latter resumes the boot argument scan.
 * The final TUNABLES callbacks use the same thread, argument blocks
 * and phase for zone defaults, SFI classes, the SK startup flag, BSD
 * boot arguments, the four SMR domains and PE console configuration.
 * 8033060 builds the timeout names. The SecureDT return sites 80332E4,
 * 8033304, 8033524 and 8033570 resume the lookup and scaling decisions.
 * 8736B94 consumes the published timeouts and the running RTC divisor.
 * The early LOCKS callbacks publish attributes, compact IDs, lock
 * objects, hash buckets and the master SMR worker. At 8730D00 the
 * dispatcher commits its upper phase and restores the arm_init caller.
 * 814FAB4 and 814FAB8 enter timer_call_init and cpu_init. The latter
 * resumes at 8153034 (MIDR), 81544FC (CLIDR), 8153064 (DFR0),
 * 81679C8 and 81679E0 (PMCR1/0). Action 8 reads a register, 32
 * writes the source GPR and 33 synchronizes a cache selection.
 * 814FABC starts the boot processor set. 8038A50 resumes the DAIF
 * read before membership publication. 814FAC0 uses the recovered
 * X20/X21 to select a memory limit. 814FB4C records the immediate
 * PAN write (action 34) and calls arm_vm_init. Its prefix at 814FEDC
 * uses the caller's BootArgs and translation rows through 8150028. */
int vm_pmap_bootstrap_phystokv_reference(
    const pmap_bootstrap_dt_bus *, mapper_word entry,
    const pmap_bootstrap_dt_state *, pmap_bootstrap_phystokv_result *,
    pmap_bootstrap_dt_state *);

/* Follow each ordinary tunable from the dispatcher through its own
 * return and cursor store. Stop at the first different call target. */
int vm_pmap_bootstrap_follow_tunables(
    const pmap_bootstrap_dt_bus *, mapper_word entry,
    const pmap_bootstrap_dt_state *, pmap_bootstrap_phystokv_result *,
    pmap_bootstrap_dt_state *);

/* Link pmap_bootstrap_startup_sequence.c and pmap_bootstrap_dt.c to run
 * successive callback and service boundaries on the caller's bus. */
int vm_pmap_bootstrap_startup_sequence(
    const pmap_bootstrap_dt_bus *, mapper_word entry,
    const pmap_bootstrap_dt_state *, pmap_bootstrap_phystokv_result *,
    pmap_bootstrap_dt_state *, mapper_word boundary);

#endif
