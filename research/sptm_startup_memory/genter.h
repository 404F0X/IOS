#ifndef SPTM_GENTER_H
#define SPTM_GENTER_H
#include <stdint.h>
struct genter_frame {uint64_t x[31];uint8_t q[32][16];uint64_t sp,pc,nzcv;};
struct genter_exception {uint64_t spsr,elr,esr,far,afsr1,sp,vbar,aspsr;};
struct genter_context {
    struct genter_exception xnu,sptm;
    uint64_t physical_pstate,sctlr,apctl,effective_pac_mask,tpidr_gl2,target;
};
int sptm_genter(uint64_t,struct genter_frame*,struct genter_context*,int);
#endif
