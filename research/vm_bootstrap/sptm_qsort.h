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
/* Optional caller-owned raw callback. Only this exact eight-word shape is
 * admitted: BTI; LDR W8,[X1]; LDR W9,[X0]; CMP W9,W8; CSET W10,LO;
 * CMP W8,W9; CSINV W0,W10,WZR,HS; RET. It sorts u32 keys at row+0
 * descending. Its entry and words are explicit ABI input, not SPTM code. */
typedef struct {mapper_word entry;uint32_t words[8];} sptm_qsort_raw_comparator;
static inline int vm_sptm_qsort_raw_comparator_matches(const sptm_qsort_raw_comparator*c,mapper_word target){
 static const uint32_t shape[8]={0xd503245f,0xb9400028,0xb9400009,0x6b08013f,0x1a9f27ea,0x6b09011f,0x5a9f2140,0xd65f03c0};
 if(!c||c->entry!=target)return 0;
 for(unsigned i=0;i<8;i++)if(c->words[i]!=shape[i])return 0;
 return 1;
}
/* Built-in88750 compares row+16 u32 pages descending. Built-in86660 reads
 * u64 start/length at row+0/+8, orders disjoint ranges ascending, and returns
 * zero for overlaps. Both are finite plain-RET leaves on this same Bus;
 * a signed pointer must first pass the caller's existing action23 BLRAA. */
int vm_sptm_qsort_comparator_state_at_reference(const mapper_bus*,mapper_word,
 mapper_word,const sptm_qsort_raw_comparator*,sptm_qsort_state*,sptm_qsort_result*);
int vm_sptm_qsort_with_comparator_state_at_reference(const mapper_bus*,mapper_word,
 mapper_word,const sptm_qsort_state*,mapper_word,unsigned,
 service_table_invoke_fn,void*,const sptm_qsort_raw_comparator*,
 sptm_qsort_result*,sptm_qsort_state*);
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
