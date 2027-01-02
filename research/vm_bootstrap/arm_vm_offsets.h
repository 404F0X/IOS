#ifndef VM_ARM_VM_OFFSETS_H
#define VM_ARM_VM_OFFSETS_H
#include "macho_query.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word sane_size,max_mem,slid_base,slid_top,dynamic_memory_begin;
 mapper_word sptm_base,sptm_top,txm_base,txm_top;
 unsigned status,returned;
} arm_vm_offsets_result;
int vm_arm_vm_offsets_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,arm_vm_offsets_result*);
#endif
