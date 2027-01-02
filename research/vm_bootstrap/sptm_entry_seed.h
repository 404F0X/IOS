#ifndef VM_SPTM_ENTRY_SEED_H
#define VM_SPTM_ENTRY_SEED_H
#include "macho_query.h"

typedef struct {
    mapper_word raw_bootargs, sp, nzcv;
} sptm_entry_seed_input;

/* Same Frame/result field order as entry_control; only masked GPRs are known. */
typedef struct {
    mapper_word x[31], defined_mask, sp, pc, nzcv;
    mapper_word stop, missing, width, reads, writes, actions;
    mapper_word failed_kind, failed_operand;
    unsigned status;
} sptm_entry_seed_result;

/* Physical branch68388 -> cold6B000, ending before table producer6B0D0.
 * load corresponds to linked S+4000. Bus actions use the control contract:
 * 11 barrier(word),12 MRS(word)->value,13 MSR(value), exact sysreg bound by PC.
 */
int vm_sptm_entry_seed_reference(const mapper_bus *, mapper_word load,
    const sptm_entry_seed_input *, sptm_entry_seed_result *);
#endif
