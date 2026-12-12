#include "mmu_runtime_channel_task_schedule.h"
/* Reuse executable algorithms. No previous objects/banks/results enter
 * either implementation; every read/action uses this call's mapper_bus. */
#define runtime_environment_initialize channel_schedule_environment_unused
#include "mmu_runtime_environment.c"
#undef runtime_environment_initialize
#define runtime_task_terminator_reference channel_schedule_terminator_unused
#include "mmu_runtime_task_terminator.c"
#undef runtime_task_terminator_reference
int runtime_channel_task_svc_transition(const thread_svc_frame*f,
    const thread_svc_bank*b,unsigned profile,mapper_word word,
    thread_svc_transition_result*out)
{return runtime_thread_svc_transition(f,b,profile,word,out);}
int runtime_channel_task_eret_transition(const thread_svc_frame*f,
    const thread_svc_bank*b,unsigned profile,mapper_word word,
    thread_svc_transition_result*out)
{return runtime_thread_eret_transition(f,b,profile,word,out);}
int runtime_channel_task_context(const mapper_bus*bus,const thread_svc_frame*f,
    thread_svc_context_result*out)
{return runtime_thread_svc_context(bus,f,out);}
int runtime_channel_task_selector(const mapper_bus*bus,const thread_schedule_frame*f,
    mapper_word daif,thread_schedule_result*out)
{return runtime_thread_schedule_reference(bus,f,daif,out);}

int runtime_channel_task_start_wait(const mapper_bus*bus,const thread_svc_frame*f,
    U daif,worker_result*out)
{
    if(!out||!f)return 4;
    memset(out,0,sizeof(*out));out->frame=*f;
    Worker*s=calloc(1,sizeof(*s));Environment*e=calloc(1,sizeof(*e));
    environment_result er={.daif=daif};
    if(!s||!e){free(s);free(e);out->status=4;return 4;}
    s->bus=bus;s->r=out;e->bus=bus;e->out=&er;e->profile=1;
    if(setjmp(e->escape)){
        out->status=er.status;out->stop=out->frame.pc=er.stop;
        out->missing=er.missing;out->width=er.width;
    }else if(!setjmp(s->escape)){
        U*x=out->frame.x;
        if(f->pc!=0x9c254)halt(s,4,f->pc,0x9c254,0);
        push(s,0x9c254,0x10,29,30);x[29]=out->frame.sp;
        x[8]=x[1];x[30]=0x9c260;
        if(x[8]!=0x38738)halt(s,4,0x9c25c,x[8],0);
        out->receiver=x[0];out->frame.sp-=0x30;
        pair(s,0x3873c,out->frame.sp+0x10,20,19);
        pair(s,0x38740,out->frame.sp+0x20,29,30);x[29]=out->frame.sp+0x20;x[19]=x[0];
        x[30]=0x38750;x[8]=rd(s,0x9c184,0xd9e28,8);out->thread=x[8];
        cmp(s,x[8],4,64);x[0]=x[8]==4?UINT32_MAX:rd(s,0x9c190,x[8]+0x10,8);x[20]=x[0];
        static const U calls[6]={0x38758,0x3876c,0x38780,0x38794,0x387a8,0x387bc};
        static const U stores[6]={0x3875c,0x38770,0x38784,0x38798,0x387ac,0x387c8};
        static const U copies[6]={0x38764,0x38778,0x3878c,0x387a0,0x387b4,0x387cc};
        static const unsigned modes[6]={2,4,8,2,4,8};
        for(unsigned i=0;i<6;i++){
            service_table_call call={0};service_table_callee_result r={.daif=er.daif};
            call.pc=calls[i];call.target=i<3?0xa4490:0xa46ec;
            call.arguments[0]=x[20];call.arguments[1]=modes[i];call.defined_argument_mask=3;
            call.return_pc=calls[i]+4;
            (void)env_invoke(e,&call,&r);
            if(r.status||!r.returned)halt(s,r.status?r.status:4,r.stop,r.missing,r.width);
            x[0]=r.value;x[1]=modes[i];x[30]=call.return_pc;
            if(i==5){x[8]=x[0];x[0]=rd(s,0x387c4,x[19]+0x70,8);}
            U value=i==5?x[8]:x[0],offset=0x78+8*i;
            wr(s,stores[i],x[19]+offset,value,8);wr(s,copies[i],x[19]+offset+0x30,value,8);
        }
        if(!x[0])halt(s,4,0x387ec,0x291a4,0);
        x[30]=0x387d8;tt_semaphore_wait(s);
        halt(s,4,0x387d8,0x387d8,0);
    }
    out->reads+=er.reads;out->writes+=er.writes;
    if(!out->status&&out->stop==0x9b764){out->status=3;out->missing=UINT64_C(0xd4000001);out->width=4;}
    free(e);free(s);return (int)out->status;
}

static void channel_request_return(Worker*s)
{
    U*x=s->r->frame.x;
    x[30]=0x9b76c;x[0]=0x50ac34;registry_lock(s);x[20]=(uint32_t)x[0];
    if((uint32_t)x[21]){
        x[21]=0xd9000;x[8]=rd(s,0x9b778,x[22]+0xe28,8);
        x[8]=rd(s,0x9b77c,x[8]+0x2a,1);
        if(x[8])halt(s,4,0x9b784,0x9b784,0);
    }
    x[0]=(uint32_t)x[20];x[30]=0x9b7cc;spin_drop(s);x[0]=(uint32_t)x[19];
    loadpair(s,0x9b7d0,s->r->frame.sp+0x50,29,30);
    loadpair(s,0x9b7d4,s->r->frame.sp+0x40,20,19);
    loadpair(s,0x9b7d8,s->r->frame.sp+0x30,22,21);
    loadpair(s,0x9b7dc,s->r->frame.sp+0x20,24,23);s->r->frame.sp+=0x60;
    mask_exit(s);
}
static void channel_ready_insert(Worker*s)
{
    U*x=s->r->frame.x;x[8]=0x50a5b8+16*(uint32_t)x[1];x[10]=1;
    x[9]=rd(s,0x9b67c,x[8]+8,8);x[10]<<=x[1]&63;
    wr(s,0x9b684,x[0],0,8);wr(s,0x9b684,x[0]+8,x[9],8);
    wr(s,0x9b688,x[9],x[0],8);wr(s,0x9b68c,x[8]+8,x[0],8);
    x[8]=0x50a000;x[9]=rd(s,0x9b694,x[8]+0x5a8,8)|x[10];
    wr(s,0x9b69c,x[8]+0x5a8,x[9],8);x[9]=(uint32_t)(rd(s,0x9b6a4,x[8]+0x5b0,4)+1);
    wr(s,0x9b6ac,x[8]+0x5b0,x[9],4);
}
static void channel_mark_ready(Worker*s)
{
    U*x=s->r->frame.x;x[8]=rd(s,0x9b990,x[0]+0x2a,1);
    if(!x[8]){x[0]=0;return;}
    x[8]=rd(s,0x9b99c,0xd9e28,8);wr(s,0x9b9a0,x[0]+0x2a,0,1);
    cmp(s,x[8],x[0],64);if(x[8]==x[0]){x[0]=0;return;}
    cmp(s,x[8],4,64);if(x[8]==4)halt(s,4,0x9b9c4,0x2e,1);
    x[9]=rd(s,0x9b9b4,x[8]+0x2a,1);
    if(x[9]){x[0]=1;return;}
    x[8]=rd(s,0x9b9bc,x[8]+0x28,1);x[9]=rd(s,0x9b9d0,x[0]+0x28,1);
    cmp(s,x[9],x[8],32);x[0]=x[9]>x[8];
}
static void channel_semaphore_post(Worker*s)
{
    U*x=s->r->frame.x;s->r->frame.sp-=0x60;x[1]=x[30];
    pair(s,0xa57b0,s->r->frame.sp+0x10,26,25);pair(s,0xa57b4,s->r->frame.sp+0x20,24,23);
    pair(s,0xa57b8,s->r->frame.sp+0x30,22,21);pair(s,0xa57bc,s->r->frame.sp+0x40,20,19);
    x[30]=x[1];pair(s,0x9a98c,s->r->frame.sp+0x50,29,30);x[29]=s->r->frame.sp+0x50;
    x[8]=rd(s,0x9a99c,x[0],8);x[9]=1;if(!x[8])wr(s,0x9a99c,x[0],1,8);
    x[22]=0x20001;cmp(s,x[8],0,64);
    if(x[8]){
        cmp(s,x[8],4,64);
        if(x[8]>=4){
            x[20]=x[0];x[30]=0x9a9c0;x[0]=0x50ac34;registry_lock(s);
            x[8]=rd(s,0x9a9c0,x[20],8);x[19]=(uint32_t)x[0];x[21]=x[8]&~UINT64_C(3);
            s->r->frame.nzcv=x[21]>>63?8:!x[21]?4:0;
            if(!x[21])halt(s,4,0x9aa10,0x9aa10,0);
            if(x[8]&2)halt(s,4,0x9aa24,0x9aa24,0);
            wr(s,0x9a9d4,x[20],0,8);x[1]=rd(s,0x9a9d8,x[21]+0x28,1);x[0]=x[21];
            wr(s,0x9a9e0,x[21]+0x18,0,8);x[30]=0x9a9e8;channel_ready_insert(s);
            x[0]=x[21];x[30]=0x9a9f0;channel_mark_ready(s);x[20]=(uint32_t)x[0];
            x[0]=(uint32_t)x[19];x[30]=0x9a9f8;spin_drop(s);
            if((uint32_t)x[20]){x[30]=0x9aa00;request_schedule(s);}
            x[22]=0;
        }
    }
    loadpair(s,0x9aa04,s->r->frame.sp+0x50,29,30);x[0]=(uint32_t)x[22];
    loadpair(s,0xa5368,s->r->frame.sp+0x40,20,19);loadpair(s,0xa536c,s->r->frame.sp+0x30,22,21);
    loadpair(s,0xa5370,s->r->frame.sp+0x20,24,23);loadpair(s,0xa5374,s->r->frame.sp+0x10,26,25);s->r->frame.sp+=0x60;
}
int runtime_channel_task_caller_post(const mapper_bus*bus,const thread_svc_frame*f,worker_result*out)
{
    if(!out||!f)return 4;
    memset(out,0,sizeof(*out));out->frame=*f;
    Worker*s=calloc(1,sizeof(*s));if(!s){out->status=4;return 4;}s->bus=bus;s->r=out;
    if(!setjmp(s->escape)){
        U*x=out->frame.x;if(f->pc!=0x9b768)halt(s,4,f->pc,0x9b768,0);
        channel_request_return(s);
        if(x[30]!=0x9bed4)halt(s,4,x[30],0x9bed4,0);
        loadpair(s,0x9bed4,out->frame.sp+0x30,29,30);x[0]=(uint32_t)x[19];
        loadpair(s,0xa5028,out->frame.sp+0x20,20,19);loadpair(s,0xa502c,out->frame.sp+0x10,22,21);
        pop(s,0xa5030,0x40,24,23);
        if(x[30]!=0x3867c)halt(s,4,x[30],0x3867c,0);
        out->receiver=x[28];x[0]=rd(s,0x3867c,x[28]+0x70,8);x[30]=0x38684;
        out->frame.sp-=0x20;pair(s,0x38998,out->frame.sp+0x10,29,30);x[29]=out->frame.sp+0x10;
        if(!x[0])halt(s,4,0x389c0,0x291a4,0);
        x[30]=0x389a8;channel_semaphore_post(s);
        halt(s,4,0x389a8,0x389a8,0);
    }
    if(!out->status&&out->stop==0x9b764){out->status=3;out->missing=UINT64_C(0xd4000001);out->width=4;}
    free(s);return(int)out->status;
}
int runtime_channel_task_wait_return(const mapper_bus*bus,const thread_svc_frame*f,worker_result*out)
{
    if(!out||!f)return 4;
    memset(out,0,sizeof(*out));out->frame=*f;
    Worker*s=calloc(1,sizeof(*s));if(!s){out->status=4;return 4;}s->bus=bus;s->r=out;
    if(!setjmp(s->escape)){
        U*x=out->frame.x;if(f->pc!=0x9b768)halt(s,4,f->pc,0x9b768,0);
        channel_request_return(s);
        if(x[30]!=0x9ac44)halt(s,4,x[30],0x9ac44,0);
        x[8]=rd(s,0x9ac44,out->frame.sp,8);cmp(s,x[8],3,64);
        if(x[8]==3)x[0]=UINT32_C(0x80020011);
        else{x[0]=0;if(x[19])wr(s,0x9ac6c,x[19],x[8],8);}
        loadpair(s,0x9ac58,out->frame.sp+0x20,29,30);
        loadpair(s,0xa51d8,out->frame.sp+0x10,20,19);out->frame.sp+=0x30;
        if(x[30]!=0x387d8)halt(s,4,x[30],0x387d8,0);
        out->receiver=x[19];x[0]=rd(s,0x387d8,x[19]+0x58,8);
        loadpair(s,0x387dc,out->frame.sp+0x20,29,30);
        loadpair(s,0x387e0,out->frame.sp+0x10,20,19);out->frame.sp+=0x30;
        out->frame.pc=out->stop=x[0];out->completed=1;
    }
    free(s);return(int)out->status;
}
