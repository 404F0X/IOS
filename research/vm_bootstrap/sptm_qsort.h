#ifndef VM_SPTM_QSORT_H
#define VM_SPTM_QSORT_H
#include "macho_query.h"
typedef struct {
 mapper_word x[31],known_mask,sp,nzcv;
 unsigned sp_known,nzcv_known;
} sptm_qsort_state;
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word comparisons,swaps,sort_calls;
 unsigned status,returned;
} sptm_qsort_result;
/* Actual6D014 qsort and its real small-array closure; X0=array, X1=count,
 * X2=row bytes, X3=signed comparator. Action23 executes the bound BLRAA,
 * operand=target pointer and initial*out=modifier; returns authenticated
 * branch target. The caller records LR=PC+4. Unknown action stops before
 * branch. Callee callbacks retain actual frames and memory access PCs.
 * Vector output is not exported; following consumers must treat it unknown.
 */
enum { SPTM_QSORT_BLRAA=23 };
int vm_sptm_qsort_state_at_reference(const mapper_bus*,mapper_word image_base,
 mapper_word entry,const sptm_qsort_state*,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,sptm_qsort_result*,
 sptm_qsort_state*);
/* Actual checked6DB0C swap leaf: preserves its live LR and returns through
 * plain RET. Exposed independently for other real qsort caller closures. */
int vm_sptm_qsort_swap_state_at_reference(const mapper_bus*,mapper_word,
 mapper_word,const sptm_qsort_state*,mapper_word,unsigned,
 service_table_invoke_fn,void*,sptm_qsort_result*,sptm_qsort_state*);
#endif
