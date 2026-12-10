#include "cpu_constructor_tail.h"
static int stop(struct cpu_tail_result *r,uint64_t pc,unsigned reason,int rc) {
    r->stop_pc=pc;r->reason=reason;return rc?rc:1;
}
static int rd(const struct cpu_tail_services *s,uint64_t pc,uint64_t a,unsigned n,uint64_t *v) {
    uint8_t q[8]={0};int rc=s->read(s->context,pc,a,q,n);if(rc)return rc;
    *v=0;for(unsigned i=0;i<n;i++)*v|=(uint64_t)q[i]<<(8*i);return 0;
}
static int wr(const struct cpu_tail_services *s,uint64_t pc,uint64_t a,unsigned n,uint64_t v) {
    uint8_t q[8];for(unsigned i=0;i<n;i++)q[i]=(uint8_t)(v>>(8*i));
    return s->write(s->context,pc,a,q,n);
}
static int pair(const struct cpu_tail_services *s,uint64_t pc,uint64_t a,uint64_t *x,uint64_t *y) {
    uint64_t first,second;int rc=rd(s,pc,a,8,&first);if(rc)return rc;
    rc=rd(s,pc,a+8,8,&second);if(rc)return rc;
    *x=first;*y=second;return 0;
}
int sptm_cpu_constructor_tail(const struct cpu_tail_services *s,uint64_t b,
    struct cpu_tail_frame *f,struct cpu_tail_result *r) {
    uint64_t value,old,target;int rc;r->stop_pc=0;r->reason=0;f->pc=b+0x89e4c;
    if(!s->arch_read)return stop(r,f->pc,CPU_TAIL_NEED_ARCH_SAMPLE,0);
    rc=s->arch_read(s->context,f->pc,UINT32_C(0xd53800a9),"mpidr_el1",&value);
    if(rc)return stop(r,f->pc,CPU_TAIL_NEED_ARCH_SAMPLE,rc);
    f->x[9]=value;f->x[9]=(f->x[9]>>8)&UINT64_C(0xffffff);f->x[10]=1;
    f->x[9]=(uint32_t)(UINT32_C(1)<<(f->x[9]&31));
    f->x[10]=b+0xa53f2;f->pc=b+0x89e64;
    rc=rd(s,f->pc,f->x[10],2,&old);if(rc)return stop(r,f->pc,CPU_TAIL_MEMORY_FAULT,rc);
    rc=wr(s,f->pc,f->x[10],2,old|(f->x[9]&0xffff));
    if(rc)return stop(r,f->pc,CPU_TAIL_MEMORY_FAULT,rc);
    f->x[10]=old;
    uint32_t tested=(uint32_t)(f->x[9]&f->x[10]);
    f->nzcv=(tested>>31?8:0)|(tested==0?4:0);f->x[9]=(tested==0);
    f->pc=b+0x89e70;rc=wr(s,f->pc,f->x[8]+2,1,f->x[9]);
    if(rc)return stop(r,f->pc,CPU_TAIL_MEMORY_FAULT,rc);
    f->pc=b+0x89e74;rc=pair(s,f->pc,f->sp+0x40,&f->x[29],&f->x[30]);
    if(rc)return stop(r,f->pc,CPU_TAIL_MEMORY_FAULT,rc);
    f->pc=b+0x89e78;rc=pair(s,f->pc,f->sp+0x30,&f->x[20],&f->x[19]);
    if(rc)return stop(r,f->pc,CPU_TAIL_MEMORY_FAULT,rc);
    f->sp+=0x50;f->pc=b+0x89e80;
    if(!s->authenticate)return stop(r,f->pc,CPU_TAIL_NEED_AUTHENTICATION,0);
    rc=s->authenticate(s->context,f->pc,f->x[30],f->sp,&target);
    if(rc)return stop(r,f->pc,CPU_TAIL_NEED_AUTHENTICATION,rc);
    f->pc=target;r->stop_pc=target;return 0;
}
