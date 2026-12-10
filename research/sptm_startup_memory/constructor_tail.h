#ifndef SPTM_CONSTRUCTOR_TAIL_H
#define SPTM_CONSTRUCTOR_TAIL_H
#include <stdint.h>
struct constructor_frame {uint64_t x[31],sp,pc,nzcv;};
struct constructor_services {
    void *context;
    int (*read)(void *,uint64_t,uint64_t,void *,uint64_t);
    int (*write)(void *,uint64_t,uint64_t,const void *,uint64_t);
    int (*arch_read)(void *,uint64_t,uint32_t,const char *,uint64_t *);
    int (*pac)(void *,uint64_t,unsigned,uint64_t,uint64_t,uint64_t *);
};
struct constructor_result {uint64_t stop_pc;uint32_t reason;};
enum {CONSTRUCTOR_RETURNED=0,CONSTRUCTOR_NEED_ARCH_READ=1,CONSTRUCTOR_FAULT=2,
      CONSTRUCTOR_NEED_PAC=3};
/* Explicit LAB staging helper: real75d50 BL and75e24..38 prologue only.
 * Required CPU/loader-dependent body is outside this staged experiment. */
int sptm_constructor_lab_frame(const struct constructor_services *,uint64_t,
    struct constructor_frame *,struct constructor_result *);
/* The complete original seven-instruction tail760f0..76108. */
int sptm_constructor_tail(const struct constructor_services *,uint64_t,
    struct constructor_frame *,struct constructor_result *);
#endif
