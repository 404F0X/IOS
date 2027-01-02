#include "mmu_runtime_channel_pool_bootstrap.h"
#include "mmu_runtime_environment_hooks.h"
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
typedef mapper_word U;
typedef struct {
    const mapper_bus*bus;channel_pool_bootstrap_result*out;
    service_table_invoke_fn invoke;void*opaque;unsigned profile;jmp_buf escape;
    service_table_invoke_fn outer_invoke;void*outer_opaque;
} PoolBootstrap;
static void pb_stop(PoolBootstrap*s,unsigned status,U pc,U missing,U width)
{s->out->status=status;s->out->stop=pc;s->out->missing=missing;s->out->width=width;longjmp(s->escape,1);}
static U pb_read(PoolBootstrap*s,U pc,U address,unsigned width)
{
    U value=0;
    if(!s->bus||!s->bus->read||!s->bus->read(s->bus->opaque,pc,address,width,&value))pb_stop(s,1,pc,address,width);
    s->out->reads++;return value;
}
static void pb_write(PoolBootstrap*s,U pc,U address,U value)
{
    if(!s->bus||!s->bus->write||!s->bus->write(s->bus->opaque,pc,address,8,value))pb_stop(s,2,pc,address,8);
    s->out->writes++;
}
static U pb_allocate(PoolBootstrap*s,U n,U ret)
{
    object_registry_result r;
    runtime_object_registry_allocate(s->bus,0x940b4,n,ret,s->out->daif,s->profile,&r);
    s->out->reads+=r.reads;s->out->writes+=r.writes;s->out->actions+=r.actions;
    s->out->allocations+=r.allocations;s->out->daif=r.daif;
    if(r.status||!r.returned){s->out->pending=r.pending;pb_stop(s,r.status?r.status:4,r.stop,r.missing,r.width);}
    return r.value;
}
static U pb_constructor(PoolBootstrap*s,U entry,const U args[4],U ret)
{
    environment_pool_result r;
    runtime_environment_pool_reference(s->bus,entry,args,ret,s->out->daif,s->profile,s->invoke,s->opaque,&r);
    s->out->reads+=r.reads;s->out->writes+=r.writes;s->out->actions+=r.actions;
    s->out->allocations+=r.allocations;s->out->daif=r.daif;
    if(r.status||!r.returned){s->out->pending=r.pending;pb_stop(s,r.status?r.status:4,r.stop,r.missing,r.width);}
    return r.value;
}
int runtime_channel_pool_bootstrap_reference(const mapper_bus*bus,U environment,U ret,U daif,
    unsigned profile,service_table_invoke_fn invoke,void*opaque,channel_pool_bootstrap_result*out)
{
    if(!out)return 4;
    memset(out,0,sizeof(*out));out->environment=environment;out->daif=daif;
    PoolBootstrap*s=calloc(1,sizeof(*s));if(!s){out->status=4;out->stop=0x1dc8c;return 4;}
    s->bus=bus;s->out=out;s->invoke=invoke;s->opaque=opaque;s->profile=profile;
    if(!setjmp(s->escape)){
        if(!bus||profile!=1)pb_stop(s,4,0x1dc8c,0x1dc8c,0);
        if(pb_read(s,0x1dc8c,environment+0x70,8))pb_stop(s,4,0x1de28,0x1de28,0);
        U object=pb_allocate(s,0x58,0x1dc9c),count=pb_read(s,0x1dc9c,environment+0xe0,8);
        U args[4]={object,0xb8256,environment,count};
        U pool=pb_constructor(s,0x34bf8,args,0x1dcb0);out->semaphore_pool=pool;
        U old=pb_read(s,0x1dcb0,environment+0x78,8);pb_write(s,0x1dcb4,environment+0x70,pool);
        if(old)pb_stop(s,4,0x1de50,0x1de50,0);
        object=pb_allocate(s,0x60,0x1dcc4);count=pb_read(s,0x1dcc4,environment+0xe8,8);
        U signal[4]={object,0xb8271,environment,count};
        pool=pb_constructor(s,0x37378,signal,0x1dcd8);out->signal_pool=pool;
        (void)pb_read(s,0x1dcd8,environment+0x80,8);pb_write(s,0x1dcdc,environment+0x78,pool);
        out->value=pool;out->stop=ret;out->returned=1;
    }
    free(s);return(int)out->status;
}
static int pb_hook(void*opaque,const service_table_call*c,service_table_callee_result*out)
{
    PoolBootstrap*s=opaque;
    if(c->target==0x1e190||c->target==0x1e1c8){
        environment_hook_result r;
        runtime_environment_hook_reference(s->bus,c->target,c->arguments[0],c->return_pc,out->daif,
            s->profile,s->outer_invoke,s->outer_opaque,&r);
        s->out->reads+=r.reads;s->out->writes+=r.writes;s->out->actions+=r.actions;
        *out=(service_table_callee_result){.value=r.value,.stop=r.stop,.missing=r.missing,.width=r.width,
            .daif=r.daif,.status=r.status,.returned=r.returned};
        return(int)r.returned;
    }
    if(s->outer_invoke)return s->outer_invoke(s->outer_opaque,c,out);
    *out=(service_table_callee_result){.stop=c->target,.missing=c->target,.daif=out->daif,.status=4};return 0;
}
int runtime_channel_all_pools_bootstrap_reference(const mapper_bus*bus,U environment,U ret,U daif,
    unsigned profile,service_table_invoke_fn invoke,void*opaque,channel_all_pools_bootstrap_result*out)
{
    if(!out)return 4;
    memset(out,0,sizeof(*out));channel_pool_bootstrap_result*r=&out->pools;r->environment=environment;r->daif=daif;
    PoolBootstrap*s=calloc(1,sizeof(*s));if(!s){r->status=4;r->stop=0x1dc84;return 4;}
    s->bus=bus;s->out=r;s->profile=profile;s->invoke=pb_hook;s->opaque=s;s->outer_invoke=invoke;s->outer_opaque=opaque;
    if(!setjmp(s->escape)){
        if(!bus||profile!=1)pb_stop(s,4,0x1dc84,0x1dc84,0);
        if(pb_read(s,0x1deec,environment+0x68,8))pb_stop(s,4,0x1dfc0,0x1dfc0,0);
        U object=pb_allocate(s,0x58,0x1df00),count=pb_read(s,0x1df00,environment+0xd8,8);
        U args[4]={object,0xb8201,environment,count};
        U pool=pb_constructor(s,0x34960,args,0x1df14);out->resource_pool=pool;
        pb_write(s,0x1df14,environment+0x68,pool);
        U take[4]={pool};U resource=pb_constructor(s,0x34a70,take,0x1df1c);
        out->heap_resource=resource;pb_write(s,0x1df1c,environment+0x40,resource);
        if(!resource)pb_stop(s,4,0x1df58,0x1df58,0);
        take[0]=pb_read(s,0x1df24,environment+0x68,8);resource=pb_constructor(s,0x34a70,take,0x1df2c);
        out->tree_resource=resource;pb_write(s,0x1df2c,environment+0x48,resource);
        if(!resource)pb_stop(s,4,0x1df8c,0x1df8c,0);
        U tree=pb_read(s,0x330b0,0x508728,8);
        if(!tree){
            tree=pb_allocate(s,0x30,0x330c8);
            /* STR WZR,STR pointer,STR vptr then paired Q-zero stores. */
            if(!s->bus->write(s->bus->opaque,0x330d0,tree+8,4,0))pb_stop(s,2,0x330d0,tree+8,4);
            r->writes++;pb_write(s,0x330d8,0x508728,tree);pb_write(s,0x330dc,tree,0xd4eb8);
            for(unsigned i=0;i<4;i++)pb_write(s,0x330e0,tree+0x10+i*8,0);
        }
        pb_write(s,0x330ec,0x508730,0x1e190);pb_write(s,0x330f4,0x508738,0x1e1c8);pb_write(s,0x330fc,0x508740,resource);
        channel_pool_bootstrap_result later;
        runtime_channel_pool_bootstrap_reference(bus,environment,ret,r->daif,profile,pb_hook,s,&later);
        r->reads+=later.reads;r->writes+=later.writes;r->actions+=later.actions;r->allocations+=later.allocations;
        r->value=later.value;r->semaphore_pool=later.semaphore_pool;r->signal_pool=later.signal_pool;
        r->pending=later.pending;r->stop=later.stop;r->missing=later.missing;r->width=later.width;
        r->daif=later.daif;r->status=later.status;r->returned=later.returned;
    }
    free(s);return(int)r->status;
}
