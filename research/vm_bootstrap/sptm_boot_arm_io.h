#ifndef VM_SPTM_BOOT_ARM_IO_H
#define VM_SPTM_BOOT_ARM_IO_H
#include "macho_query.h"

typedef struct {
    service_table_call pending;
    mapper_word value, stop, missing, width, reads, writes, actions;
    mapper_word lookup_calls, property_calls, node, compatible, compatible_bytes, flag;
    unsigned status, returned;
} sptm_boot_arm_io_result;

/* Actual74D38..74DB0, stopping before CTRR gather. X20 is the wrapper-global
 * page, X29 is main FP, and SP is the existing main-caller stack pointer.
 * Lookup72440 and property726A0 call the existing SPTM implementations;
 * actual bounded strncmp6DCA4/6BF10 controls the real58810 byte store.
 */
int vm_sptm_boot_arm_io_reference(const mapper_bus *, mapper_word entry,
    const mapper_word registers[31], mapper_word sp, mapper_word return_pc,
    unsigned profile, service_table_invoke_fn, void *, sptm_boot_arm_io_result *);
int vm_sptm_boot_arm_io_at_reference(const mapper_bus *,mapper_word image_base,
    mapper_word entry,const mapper_word registers[31],mapper_word sp,
    mapper_word return_pc,unsigned profile,service_table_invoke_fn,void *,
    sptm_boot_arm_io_result *);
/* Successful internal-boundary state, separate from the stable Result ABI.
 * Mask marks only values established/preserved by this phase. */
typedef struct {
    mapper_word x[31],defined_mask,sp,nzcv,signed_lr;
    unsigned nzcv_known;
} sptm_boot_arm_io_state;
int vm_sptm_boot_arm_io_state_at_reference(const mapper_bus *,mapper_word image_base,
    mapper_word entry,const mapper_word registers[31],mapper_word sp,
    mapper_word return_pc,unsigned profile,service_table_invoke_fn,void *,
    sptm_boot_arm_io_result *,sptm_boot_arm_io_state *);
#endif
