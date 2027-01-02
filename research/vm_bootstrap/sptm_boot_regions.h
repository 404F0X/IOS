#ifndef VM_SPTM_BOOT_REGIONS_H
#define VM_SPTM_BOOT_REGIONS_H
#include "macho_query.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions,rows,comparisons;
 unsigned status,returned,semantic_sort;
} sptm_boot_regions_result;
typedef struct {
 mapper_word x[31],known_mask,sp,nzcv;
 unsigned sp_known,nzcv_known;
} sptm_boot_regions_state;
enum { SPTM_REGIONS_PACIA_X16_X17=21, SPTM_REGIONS_AUTIBSP=22 };
/* Profile8 models actual88618 merge and its private frame, through the
 * tail-call dependency6D014. Action21 signs operand X16 with *out=X17;
 * action22 authenticates operand LR with *out=SP, returning authenticated LR.
 * Unknown architecture actions and qsort remain precise strict boundaries.
 * input_known_mask carries caller unknowns; only needed FP/LR are required.
 * SIMD Q0 is loaded from the first PA/VA pair, other Q registers are untouched.
 * Profile7 retains the original explicit PC0 semantic-sort contract and
 * exports an all-unknown State, since that boundary has no CPU-state model. */
int vm_sptm_boot_regions_state_at_reference(const mapper_bus*,mapper_word image_base,
 mapper_word entry,const mapper_word registers[31],mapper_word input_known_mask,
 mapper_word sp,mapper_word return_pc,unsigned profile,service_table_invoke_fn,
 void*,sptm_boot_regions_result*,sptm_boot_regions_state*);
int vm_sptm_boot_regions_at_reference(const mapper_bus*,mapper_word image_base,
 mapper_word entry,const mapper_word registers[31],mapper_word sp,
 mapper_word return_pc,unsigned profile,service_table_invoke_fn,void*,
 sptm_boot_regions_result*);
/* Actual88618 descriptor merge. Target qsort is reused as an algorithm
 * semantic boundary: its array accesses have pc=0, no generic CPU claim. */
int vm_sptm_boot_regions_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,sptm_boot_regions_result*);
#endif
