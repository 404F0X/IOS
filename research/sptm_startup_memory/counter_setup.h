#ifndef SPTM_COUNTER_SETUP_H
#define SPTM_COUNTER_SETUP_H
#include <stdint.h>
struct cs_frame{uint64_t x[31];uint8_t q[32][16];uint64_t sp,pc,nzcv;};
struct cs_bank{uint64_t agt_el1,agt_el12,ttbr0,tpidr,isb,dsb,tlbi;};
struct cs_services{
 void*context;
 int(*read)(void*,uint64_t,uint64_t,unsigned,uint64_t*);
 int(*write)(void*,uint64_t,uint64_t,uint64_t);
 int(*pac)(void*,uint64_t,uint64_t,uint64_t*);
};
int sptm_counter_setup(uint64_t,struct cs_frame*,struct cs_bank*,const struct cs_services*,int);
#endif
