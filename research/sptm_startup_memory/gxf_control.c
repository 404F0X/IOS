#include "gxf_control.h"
#include <string.h>
static void effect(struct gxf_control_result *r,uint64_t pc,unsigned access,unsigned reg,uint64_t value) {
    r->operations[r->effects++]=(struct gxf_control_effect){pc,value,access,reg};
    if(access)r->writes++;else r->reads++;
}
static void write_register(struct gxf_control_bank *bank,struct gxf_control_result *r,
    uint64_t pc,unsigned reg,uint64_t value) {
    bank->value[reg]=value;effect(r,pc,1,reg,value);
}
static uint32_t compare(uint64_t a,uint64_t b) {
    uint64_t q=a-b;return (uint32_t)((q>>63)<<3)|((q==0)<<2)|((a>=b)<<1)|
        (uint32_t)((((a^b)&(a^q))>>63)&1);
}
int sptm_gxf_control(uint64_t b,struct gxf_control_frame *f,struct gxf_control_bank *bank,
    uint32_t component_abi,struct gxf_control_result *r) {
    memset(r,0,sizeof *r);r->stop_pc=f->pc;
    if(f->pc!=b+0x6b7bc){r->reason=2;return 1;}
    if(!component_abi){r->reason=1;return 1;}
    /* Actual initial write has no target-supplied hardware-side-effect input.
     * It stores the current x0 into the explicitly selected component bank. */
    if((bank->value[SPRR_CONFIG]&2)&&bank->value[SPRR_CONFIG]!=f->x[0]){r->reason=3;return 1;}
    write_register(bank,r,b+0x6b7bc,SPRR_CONFIG,f->x[0]);
    r->tlbi++;r->dsb++;r->isb++;
    f->x[0]=UINT64_C(0x2020a52a302afaf5); /* Four original MOVK instructions. */
    f->x[1]=bank->value[SPRR_PPERM];effect(r,b+0x6b7dc,0,SPRR_PPERM,f->x[1]);
    f->nzcv=compare(f->x[0],f->x[1]);
    if(!(f->nzcv&4)){f->pc=b+0x6b7e4;r->stop_pc=f->pc;r->reason=4;return 1;}
    f->x[0]=UINT64_C(0x2010002030100000);
    if(bank->value[SPRR_CONFIG]&0x10){f->pc=b+0x6b7f8;r->stop_pc=f->pc;r->reason=3;return 1;}
    write_register(bank,r,b+0x6b7f8,SPRR_UPERM,f->x[0]);
    f->x[0]=0x40010;
    if(bank->value[SPRR_CONFIG]&0x20){f->pc=b+0x6b80c;r->stop_pc=f->pc;r->reason=3;return 1;}
    write_register(bank,r,b+0x6b80c,SPRR_PMPRR,f->x[0]);
    f->x[0]=0xfb;write_register(bank,r,b+0x6b820,SPRR_CONFIG,f->x[0]);
    r->isb++;r->tlbi++;r->dsb++;r->isb++;
    f->pc=f->x[30]; /* Actual6b834 RET, current LR74f94. */
    if(f->pc!=b+0x74f94){r->stop_pc=f->pc;r->reason=5;return 1;}
    f->x[19]=b+0x9c030;f->x[0]=f->x[19];f->x[30]=b+0x74fa4;
    f->x[1]=1;write_register(bank,r,b+0x6b888,GXF_CONFIG,f->x[1]);
    f->x[1]=b+0x72844;write_register(bank,r,b+0x6b894,GXF_ABORT,f->x[1]);
    f->x[1]=b+0x6b838;write_register(bank,r,b+0x6b8a0,GXF_ENTER,f->x[1]);
    r->isb++;f->x[1]=f->sp;f->pc=b+0x6b8ac;r->stop_pc=f->pc;r->reason=6;
    return 1;
}
