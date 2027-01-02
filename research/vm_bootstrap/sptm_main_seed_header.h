#ifndef VM_SPTM_MAIN_SEED_HEADER_H
#define VM_SPTM_MAIN_SEED_HEADER_H
#include "sptm_main_bootargs.h"

/* Actual caller73698..736C8. It defines its own copy arguments, calls the
 * shared checked-memmove body and stops at the real751F0 entropy consumer.
 * Unmodelled volatile/SIMD state inherited from DT stays invalid in the
 * caller's validity mask; this component supplies no values for that state. */
int vm_sptm_main_seed_header_reference(const mapper_bus *,mapper_word entry,
 const mapper_word x[31],const mapper_word q[64],mapper_word sp,mapper_word nzcv,
 unsigned profile,service_table_invoke_fn,void *,sptm_main_bootargs_result *);
#endif
