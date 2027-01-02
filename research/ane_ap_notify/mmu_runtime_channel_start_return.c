#include "mmu_runtime_channel_start_return.h"
#define runtime_channel_task_svc_transition start_return_internal_svc
#define runtime_channel_task_eret_transition start_return_internal_eret
#define runtime_channel_task_context start_return_internal_context
#define runtime_channel_task_selector start_return_internal_selector
#define runtime_channel_task_start_wait start_return_internal_start_wait
#define runtime_channel_task_caller_post start_return_internal_caller_post
#define runtime_channel_task_wait_return start_return_internal_wait_return
#include "mmu_runtime_channel_task_schedule.c"
#undef runtime_channel_task_svc_transition
#undef runtime_channel_task_eret_transition
#undef runtime_channel_task_context
#undef runtime_channel_task_selector
#undef runtime_channel_task_start_wait
#undef runtime_channel_task_caller_post
#undef runtime_channel_task_wait_return

static void sr_post_return(Worker*s)
{
    U*x=s->r->frame.x;x[22]=0;
    loadpair(s,0x9aa04,s->r->frame.sp+0x50,29,30);x[0]=(uint32_t)x[22];
    loadpair(s,0xa5368,s->r->frame.sp+0x40,20,19);
    loadpair(s,0xa536c,s->r->frame.sp+0x30,22,21);
    loadpair(s,0xa5370,s->r->frame.sp+0x20,24,23);
    loadpair(s,0xa5374,s->r->frame.sp+0x10,26,25);s->r->frame.sp+=0x60;
}
static void sr_method_return(Worker*s)
{
    U*x=s->r->frame.x;s->r->receiver=x[19];
    if((uint32_t)x[0]){
        x[8]=0x20001;cmp(s,x[0],x[8],32);
        if((uint32_t)x[0]!=(uint32_t)x[8])halt(s,4,0x11ef8,0x291a4,0);
    }
    loadpair(s,0x11eb4,s->r->frame.sp+0x20,29,30);
    loadpair(s,0x11eb8,s->r->frame.sp+0x10,20,19);s->r->frame.sp+=0x30;
    s->r->frame.pc=s->r->stop=x[30];s->r->completed=1;
}
static void sr_start_caller(Worker*s)
{
    U*x=s->r->frame.x;
    x[8]=(uint32_t)(x[0]-0x20000);
    loadpair(s,0x389ac,s->r->frame.sp+0x10,29,30);cmp(s,x[8],1,32);
    s->r->frame.sp+=0x20;x[0]=x[8]==1?0:(uint32_t)x[0];
    if(x[30]!=0x38684)halt(s,4,x[30],0x38684,0);
    x[8]=rd(s,0x38688,s->r->frame.sp+0x38,8);
    x[9]=rd(s,0x38690,0xd9cb0,8);cmp(s,x[9],x[8],64);
    if(x[9]!=x[8])halt(s,4,0x3869c,0x93528,0);
    loadpair(s,0x3843c,s->r->frame.sp+0x90,29,30);x[0]=x[19];
    loadpair(s,0x38444,s->r->frame.sp+0x80,20,19);
    loadpair(s,0x38448,s->r->frame.sp+0x70,22,21);
    loadpair(s,0x3844c,s->r->frame.sp+0x60,24,23);
    loadpair(s,0x38450,s->r->frame.sp+0x50,26,25);
    loadpair(s,0x38454,s->r->frame.sp+0x40,28,27);s->r->frame.sp+=0xa0;
    if(x[30]!=0x38394)halt(s,4,x[30],0x38394,0);
    loadpair(s,0x38394,s->r->frame.sp+0x10,29,30);s->r->frame.sp+=0x20;
    if(x[30]!=0x11da8)halt(s,4,x[30],0x11da8,0);
    s->r->receiver=x[19];wr(s,0x11da8,x[19]+0x48,x[0],8);
    if(!x[0])halt(s,4,0x11e2c,0x291a4,0);
    x[0]=rd(s,0x11db0,x[19]+0x50,8);wr(s,0x11db4,x[19]+0x80,x[20],4);
    if(!x[0])halt(s,4,0x11e60,0x291a4,0);
    x[30]=0x11dc0;tt_semaphore_wait(s);
    if((uint32_t)x[0])halt(s,4,0x11dc4,0x291a4,0);
    x[0]=rd(s,0x11e94,x[19]+0x58,8);
    if(!x[0])halt(s,4,0x11ec4,0x291a4,0);
    x[30]=0x11ea0;channel_semaphore_post(s);sr_method_return(s);
}

/*9A890's already-reserved inventory path. The real live Bus has produced
 * its inventory before this component; an exhausted inventory remains strict
 * at the first allocating path, rather than returning a fabricated node. */
static void sr_reserve_nodes(Worker*s)
{
    U*x=s->r->frame.x;push(s,0x9a890,0x40,24,23);
    pair(s,0x9a894,s->r->frame.sp+0x10,22,21);
    pair(s,0x9a898,s->r->frame.sp+0x20,20,19);
    pair(s,0x9a89c,s->r->frame.sp+0x30,29,30);x[29]=s->r->frame.sp+0x30;
    x[19]=(uint32_t)x[1];x[20]=(uint32_t)x[0];x[23]=0x50a590;x[24]=0x50a000;
    x[8]=rd(s,0x9a8b8,x[24]+0x59c,4);cmp(s,x[8],x[20],32);
    if((uint32_t)x[8]<(uint32_t)x[20])halt(s,4,0x9a8c4,0x9a8c4,0);
    x[22]=0;loadpair(s,0x9a944,s->r->frame.sp+0x30,29,30);x[0]=(uint32_t)x[22];
    loadpair(s,0xa5028,s->r->frame.sp+0x20,20,19);
    loadpair(s,0xa502c,s->r->frame.sp+0x10,22,21);pop(s,0xa5030,0x40,24,23);
}
static void sr_take_node(Worker*s)
{
    U*x=s->r->frame.x;x[8]=0x50a590;(void)rd(s,0x9a958,x[8]+0xc,4);
    x[0]=rd(s,0x9a95c,x[8],8);x[9]=rd(s,0x9a960,x[0]+8,8);
    wr(s,0x9a964,x[8],x[9],8);x[9]=(uint32_t)(rd(s,0x9a968,x[8]+0xc,4)-1);
    wr(s,0x9a970,x[8]+0xc,x[9],4);
}
static void sr_insert_node(Worker*s)
{
    U*x=s->r->frame.x;s->r->frame.sp-=0x50;
    pair(s,0x9ae34,s->r->frame.sp+0x10,24,23);
    pair(s,0x9ae38,s->r->frame.sp+0x20,22,21);
    pair(s,0x9ae3c,s->r->frame.sp+0x30,20,19);
    pair(s,0x9ae40,s->r->frame.sp+0x40,29,30);x[29]=s->r->frame.sp+0x40;
    x[8]=rd(s,0x9ae48,x[0],8);x[19]=x[1];x[20]=x[0];x[22]=x[8]&~UINT64_C(3);
    cmp(s,x[22],4,64);
    if(x[22]!=4)halt(s,4,0x9ae60,0x9ae60,0);
    x[8]=x[19]|2;wr(s,0x9aedc,x[19]+0x10,0,8);wr(s,0x9aedc,x[19]+0x18,0,8);
    wr(s,0x9aee0,x[20],x[8],8);
    loadpair(s,0x9aef0,s->r->frame.sp+0x40,29,30);
    loadpair(s,0xa5480,s->r->frame.sp+0x30,20,19);
    loadpair(s,0xa5484,s->r->frame.sp+0x20,22,21);
    loadpair(s,0xa5488,s->r->frame.sp+0x10,24,23);s->r->frame.sp+=0x50;
}
static void sr_multiple_wait(Worker*s)
{
    U*x=s->r->frame.x;push(s,0x9af00,0x30,22,21);
    pair(s,0x9af04,s->r->frame.sp+0x10,20,19);
    pair(s,0x9af08,s->r->frame.sp+0x20,29,30);x[29]=s->r->frame.sp+0x20;
    x[19]=x[1];x[20]=x[0];x[21]=0;
    for(;;){x[8]=rd(s,0x9af1c,x[19]+x[21]*8,8);if(!x[8])break;x[21]++;}
    x[0]=0x50ac34;x[30]=0x9af30;registry_lock(s);
    x[3]=(uint32_t)x[0];x[0]=x[20];x[1]=x[19];x[2]=(uint32_t)x[21];
    loadpair(s,0x9af40,s->r->frame.sp+0x20,29,30);
    loadpair(s,0x9af44,s->r->frame.sp+0x10,20,19);pop(s,0x9af48,0x30,22,21);
    s->r->frame.sp-=0x80;x[4]=x[30];x[30]=0x9ac80;
    for(unsigned j=0;j<5;j++)pair(s,0xa51b8+4*j,s->r->frame.sp+0x20+16*j,28-2*j,27-2*j);
    x[30]=x[4];pair(s,0x9ac84,s->r->frame.sp+0x70,29,30);x[29]=s->r->frame.sp+0x70;
    x[20]=x[1];x[1]=(uint32_t)x[3];x[21]=x[0];x[0]=(uint32_t)(x[2]<<1);
    x[19]=(uint32_t)x[3];x[22]=(uint32_t)x[2];x[30]=0x9aca8;sr_reserve_nodes(s);
    if((uint32_t)x[0])halt(s,4,0x9acac,0x9acac,0);
    x[10]=x[20];x[9]=4;
    for(;;){
        x[8]=rd(s,0x9acc0,x[10],8);if(!x[8])break;
        x[11]=rd(s,0x9acc8,x[8],8);cmp(s,x[11],3,64);
        if(x[11]<=3){U observed=rd(s,0x9acd4,x[8],8);
            if(observed==x[11]){wr(s,0x9acd4,x[8],x[9],8);}x[11]=observed;}
        x[10]+=8;if(x[11]&1)halt(s,4,0x9ace0,0x9ace0,0);
    }
    x[23]=rd(s,0x9ad28,x[20],8);cmp(s,x[22],1,32);x[8]=rd(s,0x9ad30,x[23],8);
    x[9]=(uint32_t)x[22]==1?x[23]:0;x[8]&=~UINT64_C(3);
    if((uint32_t)x[22]==1)cmp(s,x[8],4,64);else s->r->frame.nzcv=0;
    if(s->r->frame.nzcv&4)halt(s,4,0x9ae1c,0x9ae1c,0);
    x[26]=0;x[22]=0;pair(s,0x9ad4c,s->r->frame.sp+8,9,21);
    x[27]=x[20]+8;x[28]=4;x[21]=0xd9000;
    while(x[23]){
        x[8]=rd(s,0x9ad60,x[23],8);
        if(!(x[8]&2)){
            x[24]=x[8]&~UINT64_C(3);cmp(s,x[24],4,64);
            if(x[24]!=4)halt(s,4,0x9ad74,0x9ad74,0);
        }
        x[30]=0x9adac;sr_take_node(s);x[24]=x[0];
        x[0]=x[23];x[1]=x[24];x[30]=0x9adbc;sr_insert_node(s);
        x[8]=rd(s,0x9adbc,x[21]+0xe28,8);cmp(s,x[22],0,64);
        if(!x[22]){x[22]=x[24];}wr(s,0x9adc8,x[24],x[8],8);
        if(x[26])wr(s,0x9add0,x[26]+8,x[24],8);
        x[23]=rd(s,0x9add4,x[27],8);x[27]+=8;x[26]=x[24];
    }
    loadpair(s,0x9ade0,s->r->frame.sp+8,9,21);wr(s,0x9ade4,x[26]+8,0,8);
    cmp(s,x[9],0,64);x[1]=!x[9]?x[20]:x[9];x[0]=x[21];x[2]=x[22];x[3]=(uint32_t)x[19];
    loadpair(s,0x9adfc,s->r->frame.sp+0x70,29,30);
    loadpair(s,0x9ae00,s->r->frame.sp+0x60,20,19);
    loadpair(s,0x9ae04,s->r->frame.sp+0x50,22,21);
    loadpair(s,0x9ae08,s->r->frame.sp+0x40,24,23);
    loadpair(s,0x9ae0c,s->r->frame.sp+0x30,26,25);
    loadpair(s,0x9ae10,s->r->frame.sp+0x20,28,27);s->r->frame.sp+=0x80;
    tt_wait_enqueue(s);
}
static void sr_worker_wait_return(Worker*s)
{
    U*x=s->r->frame.x;
    x[8]=rd(s,0x9ac44,s->r->frame.sp,8);cmp(s,x[8],3,64);
    if(x[8]==3)x[0]=UINT32_C(0x80020011);
    else{x[0]=0;if(x[19])wr(s,0x9ac6c,x[19],x[8],8);}
    loadpair(s,0x9ac58,s->r->frame.sp+0x20,29,30);
    loadpair(s,0xa51d8,s->r->frame.sp+0x10,20,19);s->r->frame.sp+=0x30;
    if(x[30]!=0x11fe8)halt(s,4,x[30],0x11fe8,0);
    if((uint32_t)x[0])halt(s,4,0x11fec,0x291a4,0);
    x[0]=s->r->frame.sp+0x10;x[1]=s->r->frame.sp+0x18;
    wr(s,0x1209c,s->r->frame.sp+0x10,0,8);x[30]=0x120a4;
    sr_multiple_wait(s);
}
int runtime_channel_start_return_reference(const mapper_bus*bus,const thread_svc_frame*f,worker_result*out)
{
    if(!out||!f)return 4;
    memset(out,0,sizeof(*out));out->frame=*f;
    Worker*s=calloc(1,sizeof(*s));if(!s){out->status=4;return 4;}
    s->bus=bus;s->r=out;
    if(!setjmp(s->escape)){
        U*x=out->frame.x;if(f->pc!=0x9b768)halt(s,4,f->pc,0x9b768,0);
        channel_request_return(s);
        if(x[30]==0x9aa00){
            sr_post_return(s);
            if(x[30]==0x389a8)sr_start_caller(s);
            else if(x[30]==0x11ea0)sr_method_return(s);
            else halt(s,4,x[30],x[30],0);
        }else if(x[30]==0x9ac44)sr_worker_wait_return(s);
        else halt(s,4,x[30],x[30],0);
    }
    if(!out->status&&out->stop==0x9b764){out->status=3;out->missing=UINT64_C(0xd4000001);out->width=4;}
    free(s);return(int)out->status;
}
