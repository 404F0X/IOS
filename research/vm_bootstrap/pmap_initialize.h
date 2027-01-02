#ifndef VM_PMAP_INITIALIZE_H
#define VM_PMAP_INITIALIZE_H
#include "pmap_boot_data.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word root_pa,root_va,attribute;
 unsigned status,returned;
} pmap_initialize_result;
int vm_pmap_initialize_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,pmap_initialize_result*);
#endif
