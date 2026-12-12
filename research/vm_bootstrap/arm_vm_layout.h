#ifndef VM_ARM_VM_LAYOUT_H
#define VM_ARM_VM_LAYOUT_H
#include "macho_query.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word segments_found,sections_found,fileset_header;
 unsigned status,returned,reached_protection;
} arm_vm_layout_result;
int vm_arm_vm_layout_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,arm_vm_layout_result*);
#endif
