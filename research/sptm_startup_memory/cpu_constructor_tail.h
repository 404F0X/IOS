#ifndef SPTM_CPU_CONSTRUCTOR_TAIL_H
#define SPTM_CPU_CONSTRUCTOR_TAIL_H
#include <stdint.h>
struct cpu_tail_frame {uint64_t x[31];uint8_t q[32][16];uint64_t sp,pc,nzcv;};
struct cpu_tail_services {
    void *context;
    int (*read)(void *,uint64_t,uint64_t,void *,uint64_t);
    int (*write)(void *,uint64_t,uint64_t,const void *,uint64_t);
    int (*arch_read)(void *,uint64_t,uint32_t,const char *,uint64_t *);
    int (*authenticate)(void *,uint64_t,uint64_t,uint64_t,uint64_t *);
};
struct cpu_tail_result {uint64_t stop_pc;uint32_t reason;};
enum {CPU_TAIL_RETURNED=0,CPU_TAIL_NEED_ARCH_SAMPLE=1,CPU_TAIL_MEMORY_FAULT=2,
      CPU_TAIL_NEED_AUTHENTICATION=3};
/* Whole call runs in the caller's admitted single serial schedule; the halfword
 *read/OR/write is one modeled LDSETH operation within that schedule. */
int sptm_cpu_constructor_tail(const struct cpu_tail_services *,uint64_t,
    struct cpu_tail_frame *,struct cpu_tail_result *);
#endif
