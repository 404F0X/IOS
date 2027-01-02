#ifndef VM_SPTM_ENTRY_CONTROL_H
#define VM_SPTM_ENTRY_CONTROL_H
#include "macho_query.h"

enum sptm_entry_control_action {
    SPTM_ENTRY_CONTROL_BARRIER = 11, /* operand=instruction; out unused */
    SPTM_ENTRY_CONTROL_MRS = 12,     /* operand=instruction; out=bank value */
    SPTM_ENTRY_CONTROL_MSR = 13,     /* operand=written value; PC binds sysreg */
    SPTM_ENTRY_CONTROL_TLBI = 14,    /* operand=instruction; out unused */
    SPTM_ENTRY_CONTROL_SP = 15       /* operand=new active SP; out unused */
};

typedef struct {
    mapper_word raw_bootargs, virt_base, phys_base, root0, root1, sp, nzcv;
} sptm_entry_control_input;

typedef struct {
    mapper_word x[31], defined_mask, sp, pc, nzcv;
    mapper_word stop, missing, width, reads, writes, actions;
    mapper_word failed_kind, failed_operand;
    unsigned status;
} sptm_entry_control_result;

/* Cold _start continuation only, linked 6B374 -> 6B610 before ready MRS.
 * load is the physical address of linked S+4000. Inputs are produced by
 * independent C tables/raw component ABI, never an original target Frame.
 * SPSel MSR action must return the newly selected active SP in *out.
 * Every accepted action updates the caller's same private software bank.
 * An absent/rejected action stops status3 with missing=instruction word.
 */
int vm_sptm_entry_control_reference(const mapper_bus *, mapper_word load,
    const sptm_entry_control_input *, sptm_entry_control_result *);
#endif
