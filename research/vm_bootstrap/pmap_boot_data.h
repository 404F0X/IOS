#ifndef VM_PMAP_BOOT_DATA_H
#define VM_PMAP_BOOT_DATA_H
#include "macho_query.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 unsigned status,returned;
} pmap_boot_data_result;
int vm_pmap_boot_data_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,pmap_boot_data_result*);
#endif
