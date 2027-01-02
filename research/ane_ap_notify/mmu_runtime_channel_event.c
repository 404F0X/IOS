#include "mmu_runtime_channel_event.h"
#define runtime_worker_reference channel_event_internal_worker
#include "mmu_runtime_worker.c"
#undef runtime_worker_reference
int runtime_channel_event_reference(const mapper_bus*bus,const thread_svc_frame*f,worker_result*out)
{
    if(!out||!f)return 4;
    memset(out,0,sizeof(*out));out->frame=*f;
    Worker*s=calloc(1,sizeof(*s));if(!s){out->status=4;return 4;}s->bus=bus;s->r=out;
    if(!setjmp(s->escape)){
        U*x=out->frame.x;if(f->pc!=0x12458)halt(s,4,f->pc,0x12458,0);
        out->receiver=x[0];out->frame.sp-=0x40;
        pair(s,0x1245c,out->frame.sp+0x10,22,21);
        pair(s,0x12460,out->frame.sp+0x20,20,19);
        pair(s,0x12464,out->frame.sp+0x30,29,30);x[29]=out->frame.sp+0x30;
        x[8]=rd(s,0x1246c,x[0],8);x[19]=x[0];x[8]=rd(s,0x12474,x[8]+0x28,8);x[30]=0x1247c;
        if(x[8]!=0xa0b00)halt(s,4,x[8],x[8],0);
        push(s,0xa0b00,0x10,29,30);x[29]=out->frame.sp;
        x[0]=0xcda15;x[30]=0xa0b14;halt(s,4,0x9f270,0x9f270,0);
    }
    free(s);return(int)out->status;
}
