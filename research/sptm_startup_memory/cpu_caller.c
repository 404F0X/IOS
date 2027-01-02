#include "cpu_caller.h"
void sptm_cpu_caller_base(uint64_t b,struct cpu_caller_frame *f) {
    f->x[24]=b+0x9c030;f->pc=b+0x89650;
}
int sptm_cpu_caller(const struct cpu_caller_services *s,uint64_t b,
    struct cpu_caller_frame *f,struct cpu_caller_result *r) {
    r->stop_pc=0;r->reason=0;
    if(f->pc==b+0x896c0)f->x[20]=0;
    else if(f->pc!=b+0x896c4){r->stop_pc=f->pc;r->reason=2;return 1;}
    f->pc=b+0x896c4;
    if(!s->arch_write){r->stop_pc=f->pc;r->reason=1;return 1;}
    int rc=s->arch_write(s->context,f->pc,UINT32_C(0xd51cd058),"tpidr_el2",f->x[24]);
    if(rc){r->stop_pc=f->pc;r->reason=1;return rc;}
    f->x[22]=0xe40;f->x[23]=b+0x59000;f->x[25]=b+0xa5a68;f->x[26]=b+0x59280;
    f->x[0]=1;f->x[1]=1;f->x[2]=2;f->x[30]=b+0x89714;
    f->pc=b+0x87334;r->stop_pc=f->pc;return 0;
}
