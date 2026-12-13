#ifndef VM_SPTM_ENTRY_SLOT_CPU_H
#define VM_SPTM_ENTRY_SLOT_CPU_H
#include "sptm_boot_allocate.h"
typedef struct {
    mapper_word stop, missing, width, reads, writes, actions, cpu_id, cpus, node, record;
    unsigned status;
} sptm_entry_slot_cpu_result;
/* Main896AC MRS/AND/BL72DFC and actual CPU-node/three-property traversal.
 * status0: before BL730A4->8829C; 1/2: Bus read/write failure;
 * 3: missing architecture action (missing=word); 4: other actual BL boundary
 * (missing=target VA), or invalid entry; 5: unknown required register
 * (missing=register index; 31=SP). No unknown CPU bank/property is supplied.
 * action12 at896AC: operand0; action17/18 follow active PAuth helper ABI.
 * Helpers use the same mapped Bus, profile8; successful helper returns retain
 * known X18..29/SP and define X0/signed X30. Other volatile outputs and NZCV
 * become unknown until the following actual caller instruction defines them.
 * A strict inner helper has no frame export: its unexported GPR/SP/NZCV are
 * explicitly unknown, while all completed reads/writes/actions are retained.
 * Existing-record return is followed only to the next actual BL896BC.
 */
int vm_sptm_entry_slot_cpu_reference(const mapper_bus *, mapper_word base, mapper_word entry,
                                     const sptm_boot_allocate_state *, sptm_entry_slot_cpu_result *,
                                     sptm_boot_allocate_state *);
typedef struct {
    sptm_entry_slot_cpu_result cpu;
    mapper_word q0_valid, q0[2], rows;
} sptm_entry_slot_cpu_init_result;

/* Main 896B8 calls 89D5C with index zero. Consume the published record and
 * physical arena on the live stack. Action 12 reads the same MPIDR at 89E4C.
 * On return Q0 is newly defined, and the other vector registers are preserved. */
int vm_sptm_entry_slot_cpu_init_reference(
    const mapper_bus *, mapper_word base, mapper_word entry,
    const sptm_boot_allocate_state *, sptm_entry_slot_cpu_init_result *,
    sptm_boot_allocate_state *);
#endif
