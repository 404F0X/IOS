#ifndef VM_PE_BOOTSTRAP_H
#define VM_PE_BOOTSTRAP_H
#include "secure_dt.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 unsigned status,returned,reached_dt;
} pe_bootstrap_result;
int vm_pe_bootstrap_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,pe_bootstrap_result*);
#endif
