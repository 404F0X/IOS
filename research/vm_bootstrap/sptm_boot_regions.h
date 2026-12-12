#ifndef VM_SPTM_BOOT_REGIONS_H
#define VM_SPTM_BOOT_REGIONS_H
#include "macho_query.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions,rows,comparisons;
 unsigned status,returned,semantic_sort;
} sptm_boot_regions_result;
/* Actual88618 descriptor merge. Target qsort is reused as an algorithm
 * semantic boundary: its array accesses have pc=0, no generic CPU claim. */
int vm_sptm_boot_regions_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,sptm_boot_regions_result*);
#endif
