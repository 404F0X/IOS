#ifndef VM_SPTM_BOOT_MAPPING_H
#define VM_SPTM_BOOT_MAPPING_H
#include "macho_query.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word reserve_calls,commit_calls,region_count,comparisons,phase_flags;
 unsigned status,returned,semantic_sort;
} sptm_boot_mapping_result;
/* Actual88F14 outer mapping through890A4 boundary, calling real table
 * reserve/commit and descriptor merge. bit8 is a software translation phase;
 * architectural TTBR/SCTLR state belongs to the later89384+ path. */
int vm_sptm_boot_mapping_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,mapper_word boundary,
 unsigned profile,service_table_invoke_fn,void*,sptm_boot_mapping_result*);
#endif
