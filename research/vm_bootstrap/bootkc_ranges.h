#ifndef VM_BOOTKC_RANGES_H
#define VM_BOOTKC_RANGES_H
#include "secure_dt.h"

typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word range_count,total_pages;
 unsigned status,returned;
} bootkc_ranges_result;

int vm_bootkc_ranges_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,bootkc_ranges_result*);
#endif
