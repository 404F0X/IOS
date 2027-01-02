#include "genter.h"
/* Independent readable already-guarded hv_gxf_genter branch, then actual
 * TPIDR_GL2 writer and construction of the next SPRR permission value. */
int sptm_genter(uint64_t b,struct genter_frame*f,struct genter_context*c,int present){
    if(!present)return 1;
    if(f->pc!=b+0x6b8ac || c->target!=b+0x6b838 || (c->physical_pstate&15)!=5)return 2;
    uint64_t link=(c->physical_pstate&~UINT64_C(15))|9;
    c->sptm.spsr=link;c->sptm.elr=f->pc+4;c->sptm.esr=0xfe010000;c->sptm.aspsr|=1;
    /* Already guarded: no switch_world, no SP transfer, no MMU/key replacement. */
    c->physical_pstate=((link|0x3c0)&~UINT64_C(15))|5;
    uint64_t mask=(UINT64_C(1)<<31)|(UINT64_C(1)<<30)|(UINT64_C(1)<<27)|(UINT64_C(1)<<13);
    c->effective_pac_mask=c->sctlr&mask;
    if((c->apctl&1)&&(c->apctl&8))c->effective_pac_mask|=mask;
    f->pc=c->target;
    c->tpidr_gl2=f->x[0];
    f->x[0]=UINT64_C(0x2020a52a302afae6);
    f->pc=b+0x6b84c;
    return 3; /* next original guarded/locked permission MSR lacks its ABI */
}
