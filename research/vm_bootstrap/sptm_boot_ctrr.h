#ifndef VM_SPTM_BOOT_CTRR_H
#define VM_SPTM_BOOT_CTRR_H
#include "macho_query.h"

typedef struct {
    service_table_call pending;
    mapper_word value,stop,missing,width,reads,writes,actions;
    mapper_word queries,producer_entered,fields_written,arguments[12],argument_mask;
    unsigned status,returned;
} sptm_boot_ctrr_result;

typedef struct {
    mapper_word x[31],known_mask,sp,nzcv;
    unsigned sp_known,nzcv_known;
} sptm_boot_ctrr_state;
/* Normal-boundary callee-save state; incidental volatile/SIMD remain unknown.
 * Profile8 requests real PACIBSP/RETAB actions17/18. No extra Bus accesses. */
int vm_sptm_boot_ctrr_state_at_reference(const mapper_bus *,mapper_word image_base,
    mapper_word entry,const mapper_word registers[31],mapper_word sp,
    mapper_word return_pc,unsigned profile,service_table_invoke_fn,void *,
    sptm_boot_ctrr_result *,sptm_boot_ctrr_state *);

/* Real main gather74DB0 ->74EFC, or ordinary producer76524 ->opaque LR.
 * Profile7: serialized software CPU, inactive PAuth. Entry76524 takes x0..7
 * and four stack arguments. Action13=MSR(value);11=ISB/DSB(word);
 *14=TLBI(word). PC binds the actual system register/instruction. Missing
 * actions stop status3 with missing=raw word, retaining all earlier stores.
 */
int vm_sptm_boot_ctrr_reference(const mapper_bus *,mapper_word entry,
    const mapper_word registers[31],mapper_word sp,mapper_word return_pc,
    unsigned profile,service_table_invoke_fn,void *,sptm_boot_ctrr_result *);
int vm_sptm_boot_ctrr_at_reference(const mapper_bus *,mapper_word image_base,
    mapper_word entry,const mapper_word registers[31],mapper_word sp,
    mapper_word return_pc,unsigned profile,service_table_invoke_fn,void *,
    sptm_boot_ctrr_result *);
#endif
