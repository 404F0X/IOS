/* Independent readable CPU registration prefix and GENTER request arithmetic. */
#include <stdint.h>
#include <string.h>

typedef int (*reader)(uint64_t,void *,unsigned);
typedef int (*authenticator)(uint64_t,uint64_t,uint64_t *);

int topology_gxf_prefix(uint64_t x[31],uint64_t *sp,uint64_t *nzcv,
                        unsigned explicit_non_guarded,uint64_t daif,
                        uint32_t original_genter,reader rd,authenticator auth,
                        uint64_t out[7]) {
    if(!explicit_non_guarded)return 1;
    if((daif&~UINT64_C(0x3c0))||original_genter!=0x00201420)return 2;
    uint64_t pair[2],destination;
    x[14]=0; /* Caller selected XNU world: GXF_STATUS.GUARDED=0. */
    *nzcv=6; /* CMP X14,#0; B.NE is not taken. */
    if(!rd(*sp,pair,16))return 3;
    x[20]=pair[0];x[21]=pair[1];*sp+=16;
    *sp=x[29];
    if(!rd(*sp,pair,16))return 3;
    x[29]=pair[0];x[30]=pair[1];*sp+=16;
    if(!auth(x[30],*sp,&destination)||destination!=UINT64_C(0xfffffe000a8c8cd4))return 4;
    /* Actual RETAB returns to the trampoline, which restores its own frame. */
    *sp=x[29];
    if(!rd(*sp,pair,16))return 3;
    x[29]=pair[0];x[30]=pair[1];*sp+=16;
    if(!auth(x[30],*sp,&destination)||destination!=UINT64_C(0xfffffe000815b894))return 4;
    if(x[16]!=14||x[0]>UINT32_MAX)return 5;
    uint64_t physical=(*nzcv<<28)|daif|5;
    out[0]=physical;
    out[1]=(physical&~UINT64_C(15))|9; /* m1n1 virtual EL2h link. */
    out[2]=UINT64_C(0xfffffe000a8c8ce0); /* following GENTER PC */
    out[3]=UINT64_C(0xfe010000); /* GENTER immediate low nibble is zero. */
    out[4]=x[16];out[5]=x[0];out[6]=destination;
    return 0;
}
