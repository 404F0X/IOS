#ifndef SPTM_GUARDED_PERMISSIONS_H
#define SPTM_GUARDED_PERMISSIONS_H
#include <stdint.h>
struct gp_frame {uint64_t x[31];uint8_t q[32][16];uint64_t sp,pc,nzcv;};
struct gp_state {uint64_t pperm,uperm,config,pstate,sp0,sp1,isb,tlbi,dsb,ic;uint8_t view[16][4];};
struct gp_services {
 void*context;
 int(*write)(void*,uint64_t,uint64_t,uint64_t);
 int(*pac)(void*,uint64_t,uint64_t,uint64_t*);
};
int sptm_guarded_permissions(uint64_t,struct gp_frame*,struct gp_state*,const struct gp_services*,int);
#endif
