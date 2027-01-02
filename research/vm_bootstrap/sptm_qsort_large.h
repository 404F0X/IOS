#ifndef VM_SPTM_QSORT_LARGE_H
#define VM_SPTM_QSORT_LARGE_H
#include "sptm_qsort.h"
/* Real6D014 prefix ->6D934 median ->6D240 caller -> checked6DC10 swap,
 * partition scans/group swaps and bounded insertion -> real main RETAB.
 * Smaller-side recursion calls the actual main/small closures on the same
 * Bus; larger-side tails reuse the live frame and real median setup.
 * Count>=41 enters6D0FC on the existing main frame, constructs the three
 * sampled medians and joins the fourth actual median before partitioning.
 * Tested eight/twenty/sixty-four-row24B aligned inputs return through their
 * own main frames. Direct32/64 pivot, crossing and equal-key side-group
 * swaps retain their actual bounds and scalar access PCs. Unknown entries
 * remain explicit pending boundaries. Entries6D0FC/6D934/6D240/6D278 also accept
 * live State, as does6DC10 with the initial caller's LR=6D278. */
int vm_sptm_qsort_large_state_at_reference(const mapper_bus*,mapper_word,
 mapper_word,const sptm_qsort_state*,mapper_word,unsigned,
 service_table_invoke_fn,void*,sptm_qsort_result*,sptm_qsort_state*);
int vm_sptm_qsort_large_with_comparator_state_at_reference(const mapper_bus*,mapper_word,
 mapper_word,const sptm_qsort_state*,mapper_word,unsigned,
 service_table_invoke_fn,void*,const sptm_qsort_raw_comparator*,
 sptm_qsort_result*,sptm_qsort_state*);
#endif
