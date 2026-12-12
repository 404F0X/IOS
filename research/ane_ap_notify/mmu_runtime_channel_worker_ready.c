#include "mmu_runtime_channel_worker_ready.h"
/* The existing implementations take their state only through this mapper_bus
 * and Frame. Reuse the real post/wait, IRQ/accounting and scheduler algorithms. */
#define runtime_channel_task_svc_transition ready_internal_svc
#define runtime_channel_task_eret_transition ready_internal_eret
#define runtime_channel_task_context ready_internal_context
#define runtime_channel_task_selector ready_internal_selector
#define runtime_channel_task_start_wait ready_internal_start_wait
#define runtime_channel_task_caller_post ready_internal_caller_post
#define runtime_channel_task_wait_return ready_internal_wait_return
#include "mmu_runtime_channel_task_schedule.c"
#undef runtime_channel_task_svc_transition
#undef runtime_channel_task_eret_transition
#undef runtime_channel_task_context
#undef runtime_channel_task_selector
#undef runtime_channel_task_start_wait
#undef runtime_channel_task_caller_post
#undef runtime_channel_task_wait_return

int runtime_channel_worker_ready_reference(const mapper_bus*bus,
    const thread_svc_frame*f,worker_result*out)
{
    if(!out||!f)return 4;
    memset(out,0,sizeof(*out));out->frame=*f;
    Worker*s=calloc(1,sizeof(*s));
    if(!s){out->status=4;return 4;}
    s->bus=bus;s->r=out;
    if(!setjmp(s->escape)){
        U*x=out->frame.x;
        if(f->pc!=0x11fa0)halt(s,4,f->pc,0x11fa0,0);
        out->receiver=x[19];x[20]=x[0];
        if(!(uint32_t)x[0])halt(s,4,0x121b8,0x291a4,0);
        x[8]=rd(s,0x11fa8,x[19]+0x78,8);
        x[0]=rd(s,0x11fac,x[19]+0x50,8);
        x[9]=rd(s,0x11fb0,x[19]+0x88,8);
        wr(s,0x11fb4,out->frame.sp+0x18,x[8],8);
        wr(s,0x11fb4,out->frame.sp+0x20,x[0],8);
        wr(s,0x11fb8,out->frame.sp+0x28,x[9],8);
        wr(s,0x11fb8,out->frame.sp+0x30,0,8);
        if(!x[0])halt(s,4,0x12184,0x291a4,0);
        x[30]=0x11fc4;channel_semaphore_post(s);
        x[8]=0x20001;
        if((uint32_t)x[0])cmp(s,x[0],x[8],32);
        else out->frame.nzcv=4; /* CCMP condition NE false -> immediate NZCV4. */
        if((uint32_t)x[0]&&(uint32_t)x[0]!=0x20001)
            halt(s,4,0x121ec,0x291a4,0);
        x[21]=x[19]+0x58;x[0]=rd(s,0x11fdc,x[21],8);
        if(!x[0])halt(s,4,0x12220,0x291a4,0);
        x[30]=0x11fe8;tt_semaphore_wait(s);
        if((uint32_t)x[0])halt(s,4,0x11fec,0x11fec,0);
        out->frame.pc=out->stop=0x12094;out->completed=1;
    }
    if(!out->status&&out->stop==0x9b764){
        out->status=3;out->missing=UINT64_C(0xd4000001);out->width=4;
    }
    free(s);return(int)out->status;
}
