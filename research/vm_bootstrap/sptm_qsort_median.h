#ifndef VM_SPTM_QSORT_MEDIAN_H
#define VM_SPTM_QSORT_MEDIAN_H
#include "sptm_qsort.h"
/* Actual6D934 median-of-three closure. X0/X1/X2 reference the original
 * pointer/range records, X3 is the signed comparator, X8 is the hidden
 * output record. Same action23 BLRAA contract, including X22,X17 sites.
 * Result.comparisons counts real callbacks; swaps/sort_calls stay zero. */
int vm_sptm_qsort_median_state_at_reference(const mapper_bus*,mapper_word,
 mapper_word,const sptm_qsort_state*,mapper_word,unsigned,
 service_table_invoke_fn,void*,sptm_qsort_result*,sptm_qsort_state*);
int vm_sptm_qsort_median_with_comparator_state_at_reference(const mapper_bus*,mapper_word,
 mapper_word,const sptm_qsort_state*,mapper_word,unsigned,
 service_table_invoke_fn,void*,const sptm_qsort_raw_comparator*,
 sptm_qsort_result*,sptm_qsort_state*);
#endif
