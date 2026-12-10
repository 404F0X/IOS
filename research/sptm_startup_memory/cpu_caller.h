#ifndef SPTM_CPU_CALLER_H
#define SPTM_CPU_CALLER_H
#include <stdint.h>
struct cpu_caller_frame {uint64_t x[31];uint8_t q[32][16];uint64_t sp,pc,nzcv;};
struct cpu_caller_services {
    void *context;
    int (*arch_write)(void *,uint64_t,uint32_t,const char *,uint64_t);
};
struct cpu_caller_result {uint64_t stop_pc;uint32_t reason;};
/* Actual89648 ADR/NOP, explicitly staged because the prior CPU call entered
 *at896b8 without executing this enclosing-caller register producer. */
void sptm_cpu_caller_base(uint64_t,struct cpu_caller_frame *);
/*896c0 until the first actual BL87334. No allocator body executes here.
 *Entry may be896c0 or the paused MSR896c4 after a missing-context stop. */
int sptm_cpu_caller(const struct cpu_caller_services *,uint64_t,
    struct cpu_caller_frame *,struct cpu_caller_result *);
#endif
