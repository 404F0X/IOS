#ifndef SPTM_GXF_CONTROL_H
#define SPTM_GXF_CONTROL_H
#include <stdint.h>
struct gxf_control_frame {uint64_t x[31];uint8_t q[32][16];uint64_t sp,pc,nzcv;};
enum gxf_control_register {SPRR_CONFIG,SPRR_UPERM,SPRR_PPERM,SPRR_PMPRR,GXF_CONFIG,GXF_ABORT,GXF_ENTER};
/* These are explicit component-register slots, not M4 hardware observations. */
struct gxf_control_bank {uint64_t value[7];};
struct gxf_control_effect {uint64_t pc,value;uint32_t access,reg;};
struct gxf_control_result {
    uint64_t stop_pc;uint32_t reason,writes,reads,tlbi,dsb,isb,effects;
    struct gxf_control_effect operations[8];
};
/* A nonzero component_abi admits register storage, a complete cold cache,
 * accessible listed operations and no forced TLBI broadcast. GENTER stays
 * outside this ABI and stops before any world/MMU/PAC transition. */
int sptm_gxf_control(uint64_t base,struct gxf_control_frame *,struct gxf_control_bank *,
    uint32_t component_abi,struct gxf_control_result *);
#endif
