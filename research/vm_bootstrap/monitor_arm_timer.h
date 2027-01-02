#ifndef VM_MONITOR_ARM_TIMER_H
#define VM_MONITOR_ARM_TIMER_H
#include "monitor_cpu_pe.h"

/* Only the software timer peripheral records the two implementation-defined
 * writes. The standard counter control register has a separate input. */
typedef struct {
    uint64_t cntkctl;
    unsigned record_vendor,have_cntkctl;
} vm_monitor_timer_input;

typedef struct {
    uint64_t timebase,rate,ticks;
    uint32_t index,present;
} vm_monitor_wfe_choice;

typedef struct {
    uint64_t pc,value;
    uint32_t word,accepted;
} vm_monitor_timer_action;

typedef struct {
    vm_monitor_wfe_choice choice;
    vm_monitor_timer_action actions[5];
    uint64_t stop,missing,width,sp,boot,required_bits;
    uint32_t action_count,eventi,published,completed;
    int status;
} vm_monitor_timer_result;

int vm_monitor_wfe_select(const unsigned char *line,size_t room,uint64_t hz,vm_monitor_wfe_choice *);
/* 0 reaches the instruction after the CNTKCTL store. 1 is the first missing
 * architectural input. 2 is the kernel's out-of-range event index branch.
 * Negative results indicate an incomplete caller or missing AP bytes. */
int vm_monitor_arm_timer(const vm_monitor_pe_result *,const vm_monitor_boot_recipient_result *,
                         const vm_monitor_identity_result *,const vm_monitor_timer_input *,
                         vm_monitor_timer_result *);
#endif
