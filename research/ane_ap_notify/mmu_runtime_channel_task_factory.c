#include "mmu_runtime_channel_task_factory.h"
#define runtime_environment_pool_reference channel_task_retained_pool_reference
#define runtime_environment_pool_take channel_task_retained_pool_take
#define environment_retained_thread_reference channel_task_thread_reference
#define environment_retained_thread_factory channel_task_thread_factory
#define environment_retained_thread_factory_arch channel_task_thread_factory_arch
#define environment_retained_thread_control channel_task_thread_control
#define environment_retained_thread_reserve channel_task_thread_reserve
#define environment_retained_thread_accounting channel_task_thread_accounting
#define environment_retained_thread_irq_accounting channel_task_thread_irq_accounting
#define environment_retained_thread_request channel_task_thread_request
#define environment_retained_thread_heap channel_task_thread_heap
#include "mmu_runtime_environment_pools.c"
#undef environment_retained_thread_reference
#undef environment_retained_thread_factory
#undef environment_retained_thread_factory_arch
#undef environment_retained_thread_control
#undef environment_retained_thread_reserve
#undef environment_retained_thread_accounting
#undef environment_retained_thread_irq_accounting
#undef environment_retained_thread_request
#undef environment_retained_thread_heap
#undef runtime_environment_pool_reference
#undef runtime_environment_pool_take

typedef struct {Pools state;environment_pool_result base;channel_task_factory_result*out;} TaskFactory;
static U ct_call(TaskFactory*s,U pc,U target,const U a[8],U mask,U ret)
{
    service_table_call*c=&s->out->pending;
    *c=(service_table_call){.pc=pc,.target=target,.defined_argument_mask=mask,.return_pc=ret};
    memcpy(c->arguments,a,sizeof(c->arguments));
    service_table_callee_result r={.status=4,.stop=target,.missing=target,.daif=s->base.daif};
    if(s->state.invoke)s->state.invoke(s->state.opaque,c,&r);
    s->base.daif=r.daif;
    if(r.status||!r.returned)ep_stop(&s->state,r.status?r.status:4,r.stop,r.missing,r.width);
    memset(c,0,sizeof(*c));return r.value;
}
static int ct_compare(Pools*s,U left,U right)
{
    for(;;){U a=ep_read(s,0xa00cc,left,1),b=ep_read(s,0xa00d0,right,1);
        if(!a||a!=b)return(int)a-(int)b;
        left++;right++;}
}
static U ct_finish(Pools*s,U guard,U value)
{
    if(ep_read(s,0x38430,0xd9cb0,8)!=guard)ep_stop(s,4,0x3869c,0x93528,0);
    return value;
}
static U ct_core(TaskFactory*s,const U a[8],U sp)
{
    Pools*t=&s->state;U pool=a[0],name=a[1],priority=a[2],external_stack=a[3],size=a[4];
    s->out->pool=pool;U guard=ep_read(t,0x383c8,0xd9cb0,8);
    if(!priority)ep_stop(t,4,0x386d4,0x291a4,0);
    if(priority>=0x3f)ep_stop(t,4,0x386fc,0x291a4,0);
    if(!ct_compare(t,name,0xbb1b4))return ct_finish(t,guard,0);
    U queue=ep_read(t,0x38410,pool+0x80,8),index=0;
    if(ep_pop(t,queue,&index))return ct_finish(t,guard,0);
    U rows=ep_read(t,0x38460,pool+0x78,8),row=rows+index*0xf0;
    s->out->index=index;s->out->record=row;
    U stack=external_stack;
    if(stack){
        ep_write(t,0x3847c,row+0x38,8,stack);ep_write(t,0x38488,row+0x30,1,0);
        if(stack&15)ep_stop(t,4,0x38494,0x291a4,0);
    }else{
        size<<=2;stack=ep_aligned(t,0x10,size,0x384d8);
        ep_write(t,0x384e0,row+0x38,8,stack);
        if(!stack)ep_stop(t,4,0x3853c,0x291a4,0);
        ep_write(t,0x384f4,row+0x30,1,1);
        if(stack&15)ep_stop(t,4,0x38494,0x291a4,0);
    }
    s->out->stack=stack;s->out->stack_size=size;
    if(size&15)ep_stop(t,4,0x38508,0x291a4,0);
    if(ep_read(t,0x38570,row+0x48,8)){
        if(!external_stack){U call[8]={stack};(void)ct_call(s,0x3857c,0x93b4c,call,1,0x38580);}
        queue=ep_read(t,0x38580,pool+0x80,8);ep_push_blocking(t,queue,index);
        return ct_finish(t,guard,0);
    }
    queue=ep_read(t,0x38594,pool+0x80,8);U capacity=ep_read(t,0x3859c,pool+0x90,8);
    U remaining=ep_occupancy(t,queue),peak=ep_read(t,0x385a8,pool+0xa8,8),used=capacity-(uint32_t)remaining;
    ep_write(t,0x385c8,pool+0xa8,8,peak>used?peak:used);ep_string(t,row+2,name,0x20);
    ep_write(t,0x385d8,row+0x28,8,priority);ep_write(t,0x385dc,row,1,1);
    ep_write(t,0x385e8,row+0x68,4,UINT32_MAX);ep_write(t,0x385f4,row+0x40,8,size);
    ep_write(t,0x38600,row+0x58,8,a[5]);ep_write(t,0x38600,row+0x60,8,a[6]);
    ep_write(t,0x3860c,row+1,1,a[7]);
    /* These real stack arrays are an escaping part of the9B224 ABI. */
    ep_write(t,0x38618,sp+0x30,4,0xd);
    ep_write(t,0x38620,sp+0x28,8,UINT64_C(0xb0000000a));
    ep_write(t,0x38628,sp+0x10,8,pool+0xc0);ep_write(t,0x38628,sp+0x18,8,(uint32_t)a[7]^1);
    ep_write(t,0x38630,sp+0x20,8,UINT64_MAX);
    U stack_argument=ep_read(t,0x38638,row+0x38,8),size_argument=ep_read(t,0x38638,row+0x40,8);
    U args[8]={row+2,0x38738,row,stack_argument,size_argument,1,3,sp+0x28};
    ep_write(t,0x3863c,sp,8,sp+0x10);s->out->callee_sp=sp;
    U thread=ct_call(s,0x38640,0x9b224,args,0xff,0x38644);
    if(!thread)ep_stop(t,4,0x386a0,0x291a4,0);
    ep_write(t,0x3864c,row+0x48,8,thread);
    U query[8]={thread};U id=ct_call(s,0x38650,0x9c018,query,1,0x38654);
    ep_write(t,0x38654,row+0x50,8,id);
    U published_pool=ep_read(t,0x38660,0x5087a0,8),publish[8]={published_pool,row,0};
    (void)ct_call(s,0x38668,0x38820,publish,7,0x3866c);
    U requested_thread=ep_read(t,0x3866c,row+0x48,8),requested_priority=ep_read(t,0x38674,row+0x28,8);
    U request[8]={requested_thread,4,requested_priority};
    (void)ct_call(s,0x38678,0x9bc20,request,7,0x3867c);
    U wake[8]={ep_read(t,0x3867c,row+0x70,8)};(void)ct_call(s,0x38680,0x38994,wake,1,0x38684);
    if(ep_read(t,0x38690,0xd9cb0,8)!=guard)ep_stop(t,4,0x3869c,0x93528,0);
    return thread;
}
int runtime_channel_task_factory_reference(const mapper_bus*bus,U entry,const U incoming[8],U sp,U ret,
    U daif,unsigned profile,service_table_invoke_fn invoke,void*opaque,channel_task_factory_result*out)
{
    if(!out)return 4;
    memset(out,0,sizeof(*out));out->daif=daif;
    TaskFactory*s=calloc(1,sizeof(*s));if(!s){out->status=4;out->stop=entry;return 4;}
    s->out=out;s->base.daif=daif;s->state=(Pools){.bus=bus,.out=&s->base,.invoke=invoke,.opaque=opaque,.profile=profile};
    Pools*previous=environment_active;environment_active=&s->state;volatile U call_sp=sp;
    if(!setjmp(s->state.escape)){
        if(!bus||!incoming||profile!=1||(entry!=0x38268&&entry!=0x383a0))ep_stop(&s->state,4,entry,entry,0);
        U a[8];memcpy(a,incoming,sizeof(a));
        if(entry==0x38268){
            if(!a[2])ep_stop(&s->state,4,0x382e0,0x291a4,0);
            if((uint32_t)a[2]&1)ep_stop(&s->state,4,0x38314,0x291a4,0);
            if(a[2]>=0x7d)ep_stop(&s->state,4,0x38348,0x291a4,0);
            U mapped=63-(((uint32_t)a[2]>>1)&255);
            if(mapped<=1||mapped>=62)ep_stop(&s->state,4,0x3829c,0x28f1c,0);
            a[7]=a[6];a[6]=a[5];a[5]=a[4];a[4]=a[3]<<2;a[3]=0;a[2]=mapped;call_sp-=0x20;
        }
        out->value=ct_core(s,a,call_sp-0xa0);out->stop=ret;out->returned=1;
    }
    environment_active=previous;out->daif=s->base.daif;
    out->reads=s->base.reads;out->writes=s->base.writes;out->actions=s->base.actions;out->allocations=s->base.allocations;
    if(s->base.status){out->status=s->base.status;out->stop=s->base.stop;out->missing=s->base.missing;out->width=s->base.width;
        if(s->base.pending.target)out->pending=s->base.pending;}
    free(s->state.factory_storage);free(s);return(int)out->status;
}
