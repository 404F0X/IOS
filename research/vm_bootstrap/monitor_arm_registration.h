#ifndef VM_MONITOR_ARM_REGISTRATION_H
#define VM_MONITOR_ARM_REGISTRATION_H
#include "monitor_arm_matrix.h"
#include "monitor_cpu_first.h"

typedef struct {
    vm_monitor_cpu_first_result first;
    vm_boot_topology_cursor cursor;
    uint64_t stop,sp,boot,cpus,tree_bytes,missing,width;
    unsigned char offsets[16];
    unsigned kernel_shift,user32_shift,pointer_reads,defaults_checked;
    int status;
} vm_monitor_registration_result;

/* Normal projected startup only. The stop is immediately before the first
 * external registration call. No registration result is supplied. */
int vm_monitor_arm_registration(const vm_monitor_timer_result *,const vm_monitor_matrix_result *,
                                const vm_monitor_pe_result *,
                                const vm_monitor_boot_recipient_result *,const vm_monitor_pe_seed *,
                                const vm_monitor_cpu_seed *,const unsigned char *,size_t,
                                vm_monitor_registration_result *);
#endif
