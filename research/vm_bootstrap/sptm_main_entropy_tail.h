#ifndef VM_SPTM_MAIN_ENTROPY_TAIL_H
#define VM_SPTM_MAIN_ENTROPY_TAIL_H
#include "sptm_boot_entropy.h"
typedef struct {
 service_table_call pending;
 mapper_word x[31],defined_mask,sp,nzcv;
 mapper_word value,stop,missing,width,reads,writes,actions,seed_total;
 sptm_boot_entropy_result cl4;
 unsigned status,returned;
} sptm_main_entropy_tail_result;
/* Internal main736CC continuation: X0 is the first seed length, X19 and
 * X20..29 are the preserved actual caller values. Other volatile inputs are
 * unknown. Profile8 executes the nested genuine PAC/RETAB helper. A zero
 * status at736F4 denotes an internal boundary, not a function return. */
int vm_sptm_main_entropy_tail_reference(const mapper_bus*,mapper_word entry,
 const mapper_word x[31],mapper_word sp,unsigned profile,
 service_table_invoke_fn,void*,sptm_main_entropy_tail_result*);
#endif
