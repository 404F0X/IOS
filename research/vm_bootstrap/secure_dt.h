#ifndef VM_SECURE_DT_H
#define VM_SECURE_DT_H
#include "macho_query.h"

typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 unsigned status,returned;
} secure_dt_result;

/* Target SecureDT initialization, lookup and property helpers. Caller owns
 * all tree bytes and runtime storage; no host parser supplies query results. */
int vm_secure_dt_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,secure_dt_result*);
#endif
