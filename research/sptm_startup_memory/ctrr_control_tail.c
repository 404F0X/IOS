#include <stdint.h>
#include <stddef.h>
#include <string.h>
#define BASE UINT64_C(0xfffffff027000000)

/* Only the enumerated pinned-m1n1 VREG projection.  No device effects. */
struct tail_bank {
    uint64_t unnamed_c8_5, pmcr1_gl1, gxf_enter, sptm_vbar, gxf_config;
    uint32_t writes, isb;
};
struct tail_frame { uint64_t x[31], sp, pc, nzcv; };
typedef int (*tail_auth_fn)(uint64_t signed_lr, uint64_t sp, uint64_t *target);

int ctrr_tail_write(struct tail_bank *b, uint64_t pc, uint32_t word, uint64_t val)
{
    static const uint32_t pcs[5]={0x75760,0x75764,0x6b8b8,0x6b8c4,0x6b8dc};
    static const uint32_t words[5]={0xd51ef8a8,0xd519f848,0xd51ef822,0xd51efa42,0xd51ef140};
    unsigned i=b->writes;
    if(i>=5 || pc!=BASE+pcs[i] || word!=words[i] || (i==4 && !b->isb)) return -1;
    switch(i) {
        case 0: b->unnamed_c8_5=val; break;
        case 1: b->pmcr1_gl1=val; break;
        case 2: b->gxf_enter=val; break;
        case 3: b->sptm_vbar=val; break;
        case 4: b->gxf_config=val; break;
    }
    b->writes++;
    return 0;
}
int ctrr_tail_isb(struct tail_bank *b, uint64_t pc, uint32_t word)
{
    if(pc!=BASE+0x6b8c8 || word!=0xd5033fdf || b->writes!=4 || b->isb) return -1;
    b->isb=1;
    return 0;
}
/* The real function suffix: two shadow MSRs, saved frame/PAC epilogue,
 * branch to GXF finalization, vector publication, ISB, config and RET.
 * Authentication is a required successful callback, never a pointer strip. */
int ctrr_tail_run(struct tail_bank *b, struct tail_frame *f,
                  const unsigned char *stack, uint64_t stack_base, size_t stack_size,
                  tail_auth_fn authenticate)
{
    uint64_t signed_lr, target;
    if(f->pc!=BASE+0x75760 || f->sp<stack_base ||
       f->sp-stack_base>stack_size || stack_size-(f->sp-stack_base)<0x50) return -1;
    if(ctrr_tail_write(b,f->pc,0xd51ef8a8,f->x[8]) ||
       ctrr_tail_write(b,f->pc+4,0xd519f848,f->x[8])) return -2;
    size_t off=(size_t)(f->sp-stack_base);
    memcpy(&f->x[29],stack+off+0x40,8);
    memcpy(&signed_lr,stack+off+0x48,8);
    memcpy(&f->x[20],stack+off+0x30,8);
    memcpy(&f->x[19],stack+off+0x38,8);
    f->sp+=0x50;
    if(!authenticate || authenticate(signed_lr,f->sp,&target)) return -3;
    f->x[30]=target;
    f->x[2]=BASE+0x603f8;
    if(ctrr_tail_write(b,BASE+0x6b8b8,0xd51ef822,f->x[2])) return -4;
    f->x[2]=BASE+0x64000;
    if(ctrr_tail_write(b,BASE+0x6b8c4,0xd51efa42,f->x[2]) ||
       ctrr_tail_isb(b,BASE+0x6b8c8,0xd5033fdf)) return -5;
    f->x[0]=0x2d;
    if(ctrr_tail_write(b,BASE+0x6b8dc,0xd51ef140,f->x[0])) return -6;
    f->pc=f->x[30];
    return 0;
}
