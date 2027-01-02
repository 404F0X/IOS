#include "mmu_runtime_environment_return.h"
#include "mmu_runtime_timer.h"
#include "mmu_runtime_timer_accounting.h"
/* Reuse the existing executable algorithms, not their previous outputs.
 * Including these two implementations makes the existing once/registration
 * tail helpers available without modifying their finished public interfaces.
 * Do not also link their separate translation units with this module. */
#include "mmu_runtime_environment_pools.c"
#define runtime_environment_initialize environment_return_retained_initialize
#include "mmu_runtime_environment.c"
#undef runtime_environment_initialize

typedef struct {
    environment_return_result *out;
    thread_return_read read;thread_return_write write;void *opaque;
    jmp_buf escape;
} Escaped;
static void er_stop(Escaped*s,unsigned status,U pc,U missing,U width)
{
    s->out->status=status;s->out->frame.pc=pc;s->out->missing=missing;s->out->width=width;
    longjmp(s->escape,1);
}
static void er_pair(Escaped*s,U pc,unsigned a,unsigned b,U offset,U increment)
{
    unsigned char bytes[16];U address=s->out->frame.sp+offset;
    if(!s->read(s->opaque,pc,address,16,bytes))er_stop(s,1,pc,address,16);
    U low=0,high=0;
    for(unsigned i=0;i<8;i++){low|=(U)bytes[i]<<(8*i);high|=(U)bytes[i+8]<<(8*i);}
    s->out->reads++;s->out->frame.x[a]=low;s->out->frame.x[b]=high;
    s->out->frame.sp+=increment;
}
static void er_pool_status(Escaped*s,const environment_pool_result*r)
{
    s->out->daif=r->daif;s->out->reads+=r->reads;s->out->writes+=r->writes;
    s->out->actions+=r->actions;s->out->allocations+=r->allocations;
    if(r->status||!r->returned){s->out->pending=r->pending;
        er_stop(s,r->status?r->status:4,r->stop,r->missing,r->width);}
}
int runtime_environment_return_reference(const thread_return_frame*initial,U daif,
    thread_return_read read,thread_return_write write,mapper_action_fn action,void*byte_opaque,
    const mapper_bus*bus,unsigned profile,service_table_invoke_fn invoke,void*opaque,
    environment_return_result*out)
{
    if(!out)return 4;
    memset(out,0,sizeof(*out));out->daif=daif;
    if(!initial||!read||!write||!bus||profile!=1){out->status=4;return 4;}
    thread_return_result returned;
    int rc=runtime_thread_return_reference(initial,daif,read,write,action,byte_opaque,&returned);
    out->frame=returned.frame;out->daif=returned.daif;
    out->reads=returned.reads;out->writes=returned.writes;out->actions=returned.actions;
    if(rc||returned.status||!returned.returned){out->status=returned.status?returned.status:4;
        out->missing=returned.missing;out->width=returned.width;return (int)out->status;}
    Escaped state={.out=out,.read=read,.write=write,.opaque=byte_opaque},*s=&state;
    if(setjmp(s->escape))return(int)out->status;
    thread_return_frame*f=&out->frame;
    if(f->pc!=0x9dd48)er_stop(s,4,f->pc,f->pc,0);
    U thread=f->x[0],worker=f->x[19];
    er_pair(s,0x9dd50,29,30,0x10,0);

    environment_result er={.daif=out->daif};
    Environment env={.bus=bus,.out=&er,.invoke=invoke,.opaque=opaque,.profile=profile};
    if(setjmp(env.escape)){out->daif=er.daif;out->pending=er.pending;
        er_stop(s,er.status,er.stop,er.missing,er.width);}
    env_write(&env,0x9dd5c,worker,8,thread);
    er_pair(s,0x9dd60,20,19,0,0x20);
    if(f->x[30]!=0x9c5d8)er_stop(s,4,0x9dd68,f->x[30],0);
    if(!thread)er_stop(s,4,0x9c5dc,UINT32_C(0x80000008),0);

    environment_pool_result pr={.daif=er.daif};
    Pools pools={.bus=bus,.out=&pr,.invoke=env_invoke,.opaque=&env,.profile=profile};
    if(setjmp(pools.escape)){pr.returned=0;er_pool_status(s,&pr);}
    ep_once(&pools);
    er_pair(s,0x9c600,29,30,0,0x10);
    if(f->x[30]!=0x37a94)er_stop(s,4,0x9c60c,f->x[30],0);
    U status=ep_register_work(&pools,0x50aa08,0x50aa48);
    pr.returned=1;pr.stop=0x37a94;er_pool_status(s,&pr);er.daif=out->daif;
    if((uint32_t)status)er_stop(s,4,0x37ac0,status,0);

    U task=f->x[19],last_resource=f->x[20],publication=f->x[21];
    er_pair(s,0x37c70,29,30,0x70,0);
    env_write(&env,0x37c7c,publication+0x7a0,8,task);
    env_write(&env,0x37c80,task+0xc0,8,0x37d30);
    env_write(&env,0x37c80,task+0xc8,8,last_resource);
    er_pair(s,0x37c84,20,19,0x60,0);er_pair(s,0x37c88,22,21,0x50,0);
    er_pair(s,0x37c8c,24,23,0x40,0);er_pair(s,0x37c90,26,25,0x30,0);
    er_pair(s,0x37c94,28,27,0x20,0);f->sp+=0x80;
    if(f->x[30]!=0x1dd28)er_stop(s,4,0x37c9c,f->x[30],0);
    out->task=task;out->environment=f->x[19];
    env_write(&env,0x1dd2c,f->x[19]+0x80,8,task);
    if(env_read(&env,0x1dd30,0x5085c0,8))er_stop(s,4,0x1dd60,0x291a4,0);
    U pool=env_read(&env,0x1dd7c,0x508760,8);
    environment_pool_result taken;
    (void)runtime_environment_pool_take(bus,pool,0x1dd84,er.daif,profile,env_invoke,&env,&taken);
    er_pool_status(s,&taken);er.daif=out->daif;
    /* The callee's private output temporary SP+8 is represented by its
     * actual scalar result, while the escaped caller's saved pairs below
     * are consumed from the original same-Bus stack. */
    U print=taken.resource;env_write(&env,0x1dd88,0x5085c0,8,print);
    if(!print)er_stop(s,4,0x1ddcc,0x291a4,0);
    runtime_sync_result sync;
    (void)runtime_sync_reference(bus,print,0x1dd94,er.daif,profile,&sync);
    out->reads+=sync.reads;out->writes+=sync.writes;er.daif=sync.daif;
    if(sync.status||!sync.returned)er_stop(s,sync.status?sync.status:4,sync.stop,sync.missing,sync.width);
    f->x[0]=sync.value;out->print_lock=print;
    er_pair(s,0x1dd94,29,30,0x20,0);er_pair(s,0x1dd98,20,19,0x10,0);f->sp+=0x30;
    f->pc=f->x[30];out->daif=er.daif;out->reads+=er.reads;out->writes+=er.writes;
    out->allocations+=er.allocations;
    if(f->pc!=0x7cac)er_stop(s,4,0x1dda0,f->pc,0);
    out->returned=1;return 0;
}
