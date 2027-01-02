#include "constructor_tail.h"

static int stopped(struct constructor_result *r,uint64_t pc,unsigned reason,int rc) {
    r->stop_pc=pc;r->reason=reason;return rc?rc:1;
}
static int store(const struct constructor_services *s,uint64_t pc,uint64_t a,uint64_t v) {
    uint8_t q[8];for(unsigned i=0;i<8;i++)q[i]=(uint8_t)(v>>(8*i));
    return s->write(s->context,pc,a,q,8);
}
static int pair(const struct constructor_services *s,uint64_t pc,uint64_t a,
                uint64_t *x,uint64_t *y) {
    uint8_t q[8];uint64_t first=0,second=0;int rc;
    rc=s->read(s->context,pc,a,q,8);if(rc)return rc;
    for(unsigned i=0;i<8;i++)first|=(uint64_t)q[i]<<(8*i);
    rc=s->read(s->context,pc,a+8,q,8);if(rc)return rc;
    for(unsigned i=0;i<8;i++)second|=(uint64_t)q[i]<<(8*i);
    *x=first;*y=second;return 0;
}
int sptm_constructor_lab_frame(const struct constructor_services *s,uint64_t b,
    struct constructor_frame *f,struct constructor_result *r) {
    int rc;uint64_t signed_lr;
    r->stop_pc=0;r->reason=0;
    /* Actual BL sets LR; execution is then explicitly staged past the CPU
     * context reads to the real constructor prologue, never through its body. */
    f->x[30]=b+0x75d54;f->pc=b+0x75e24;
    if(!s->pac)return stopped(r,f->pc,CONSTRUCTOR_NEED_PAC,0);
    rc=s->pac(s->context,f->pc,0,f->x[30],f->sp,&signed_lr);
    if(rc)return stopped(r,f->pc,CONSTRUCTOR_NEED_PAC,rc);
    f->x[30]=signed_lr;f->sp-=0x40;
    const unsigned regs[8]={24,23,22,21,20,19,29,30};
    for(unsigned i=0;i<8;i++) {
        f->pc=b+0x75e28+(i/2)*4;
        rc=store(s,f->pc,f->sp+i*8,f->x[regs[i]]);
        if(rc)return stopped(r,f->pc,CONSTRUCTOR_FAULT,rc);
    }
    f->x[29]=f->sp+0x30;f->pc=b+0x75e3c;r->stop_pc=f->pc;return 0;
}
int sptm_constructor_tail(const struct constructor_services *s,uint64_t b,
    struct constructor_frame *f,struct constructor_result *r) {
    int rc;uint64_t value,target;r->stop_pc=0;r->reason=0;f->pc=b+0x760f0;
    if(!s->arch_read)return stopped(r,f->pc,CONSTRUCTOR_NEED_ARCH_READ,0);
    rc=s->arch_read(s->context,f->pc,UINT32_C(0xd53be0c9),"cntvctss_el0",&value);
    if(rc)return stopped(r,f->pc,CONSTRUCTOR_NEED_ARCH_READ,rc);
    f->x[9]=value;f->pc=b+0x760f4;
    rc=store(s,f->pc,f->x[8]+0x128,f->x[9]);
    if(rc)return stopped(r,f->pc,CONSTRUCTOR_FAULT,rc);
    const unsigned regs[8]={29,30,20,19,22,21,24,23};
    const unsigned offsets[4]={0x30,0x20,0x10,0};
    for(unsigned i=0;i<4;i++) {
        f->pc=b+0x760f8+i*4;
        rc=pair(s,f->pc,f->sp+offsets[i],&f->x[regs[i*2]],&f->x[regs[i*2+1]]);
        if(rc)return stopped(r,f->pc,CONSTRUCTOR_FAULT,rc);
    }
    f->sp+=0x40;f->pc=b+0x76108;
    if(!s->pac)return stopped(r,f->pc,CONSTRUCTOR_NEED_PAC,0);
    rc=s->pac(s->context,f->pc,1,f->x[30],f->sp,&target);
    if(rc)return stopped(r,f->pc,CONSTRUCTOR_NEED_PAC,rc);
    f->pc=target;r->stop_pc=target;return 0;
}
