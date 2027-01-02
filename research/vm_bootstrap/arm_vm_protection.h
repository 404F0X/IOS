#ifndef VM_ARM_VM_PROTECTION_H
#define VM_ARM_VM_PROTECTION_H
#include "secure_dt.h"

typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word lowest,lowest_ro,extra_base,extra_size,trust_base,trust_size;
 unsigned status,returned;
} arm_vm_protection_result;

int vm_arm_vm_protection_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,arm_vm_protection_result*);
#endif
