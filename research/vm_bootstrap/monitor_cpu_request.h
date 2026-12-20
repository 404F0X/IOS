#ifndef VM_MONITOR_CPU_REQUEST_H
#define VM_MONITOR_CPU_REQUEST_H
#include "monitor_arm_registration.h"
#include "sptm_register_cpu_entry.h"

typedef struct {
    uint64_t pc,address,value;
} vm_monitor_cpu_spill;
typedef struct {
    sptm_register_cpu_entry_result entry;
    vm_monitor_cpu_spill spills[6];
    uint64_t sp,fp,row,logical;
    unsigned count;
    int status;
} vm_monitor_cpu_request_result;

/* The external CPU supplies architectural operations. This caller owns
 * only the six stack slots below the actual topology frame. */
int vm_monitor_cpu_request(const vm_monitor_registration_result *,mapper_action_fn,void *,
                           vm_monitor_cpu_request_result *);
#endif
