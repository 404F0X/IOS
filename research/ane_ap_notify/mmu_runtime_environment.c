#include "mmu_runtime_environment.h"
#include "mmu_runtime_environment_pools.h"
#include "mmu_runtime_object_registry.h"
#include "mmu_runtime_environment_hooks.h"
#include "mmu_runtime_sync.h"
#include "mmu_runtime_timer.h"
#include "mmu_runtime_timer_accounting.h"
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;environment_result *out;
    service_table_invoke_fn invoke;void *opaque;unsigned profile;jmp_buf escape;
} Environment;
static void env_stop(Environment*s,unsigned status,U pc,U missing,U width)
{
    s->out->status=status;s->out->stop=pc;s->out->missing=missing;s->out->width=width;
    longjmp(s->escape,1);
}
static U env_read(Environment*s,U pc,U address,unsigned width)
{
    U value=0;
    if(!s->bus||!s->bus->read||!s->bus->read(s->bus->opaque,pc,address,width,&value))
        env_stop(s,1,pc,address,width);
    s->out->reads++;return width<8?value&((UINT64_C(1)<<(width*8))-1):value;
}
static void env_write(Environment*s,U pc,U address,unsigned width,U value)
{
    if(width==4)value=(uint32_t)value;
    if(!s->bus||!s->bus->write||!s->bus->write(s->bus->opaque,pc,address,width,value))
        env_stop(s,2,pc,address,width);
    s->out->writes++;
}
static U env_action(Environment*s,unsigned kind,U pc,U operand)
{
    U value=0;
    if(!s->bus||!s->bus->action||!s->bus->action(s->bus->opaque,kind,pc,operand,&value))
        env_stop(s,3,pc,operand,kind==MAPPER_MRS?8:0);
    if(kind==MAPPER_MRS&&(operand&~UINT64_C(31))==UINT64_C(0xd53b4220))s->out->daif=value;
    if(kind==MAPPER_DAIFSET)s->out->daif|=operand<<6;
    else if(kind==MAPPER_DAIFCLR)s->out->daif&=~(operand<<6);
    return value;
}
static U env_timer(Environment*,U,U,U,U);
static U env_clock_ticks(Environment*s,U vp,U slot,U call)
{
    U vptr=env_read(s,vp,0xd9d08,8),fn=env_read(s,slot,vptr+0x18,8);
    if(fn!=0x94644)env_stop(s,4,call,fn,0);
    return env_timer(s,fn,0xd9d08,0,call+4);
}
static int env_timer_read(void*opaque,U pc,U address,unsigned width,U*out)
{*out=env_read(opaque,pc,address,width);return 1;}
static int env_timer_write(void*opaque,U pc,U address,unsigned width,U value)
{env_write(opaque,pc,address,width,value);return 1;}
static int env_timer_arch(void*opaque,U pc,unsigned reg,U*out)
{
    Environment*s=opaque;
    if(pc!=0x94644||reg!=TIMER_CNTPCT_EL0)env_stop(s,4,pc,reg,8);
    *out=env_action(s,MAPPER_MRS,pc,UINT64_C(0xd53be028));return 1;
}
static U env_timer(Environment*s,U entry,U object,U argument,U ret)
{
    if(entry!=0x94644&&entry!=0x99b4c)env_stop(s,4,entry,entry,0);
    timer_result r;
    (void)runtime_timer_reference(entry,object,argument,0,0,ret,s->out->daif,
        env_timer_read,env_timer_write,env_timer_arch,s,&r);
    s->out->daif=r.daif;
    if(r.status)env_stop(s,r.status,r.stop,r.missing,r.missing_size);
    return r.value;
}
static unsigned env_disable(Environment*);
static U env_account_read(void*host,U pc,U address,unsigned width)
{return env_read(host,pc,address,width);}
static void env_account_write(void*host,U pc,U address,unsigned width,U value)
{env_write(host,pc,address,width,value);}
static U env_account_ticks(void*host,U vp,U slot,U call)
{return env_clock_ticks(host,vp,slot,call);}
static unsigned env_account_disable(void*host){return env_disable(host);}
static void env_account_external(void*host,U pc,U target,U a,U b)
{
    Environment*s=host;service_table_call*c=&s->out->pending;memset(c,0,sizeof(*c));
    c->pc=pc;c->target=target;c->arguments[0]=a;c->arguments[1]=b;
    c->defined_argument_mask=3;c->return_pc=pc+4;env_stop(s,4,pc,target,0);
}
static timer_accounting_services env_accounting(Environment*s)
{
    timer_accounting_services a={s,env_account_read,env_account_write,
        env_account_ticks,env_account_disable,env_account_external};return a;
}
static unsigned env_disable(Environment*s)
{
    U old=env_action(s,MAPPER_MRS,0x9466c,UINT64_C(0xd53b4228));
    env_action(s,MAPPER_DAIFSET,0x94670,2);
    if(!(old&128)&&(env_read(s,0x94684,0xb0380,1)&4)){
        U object=env_read(s,0x94690,0x50ab18,8);
        if(object){U now=env_clock_ticks(s,0x946a0,0xa50d8,0xa50dc);
            object=env_read(s,0x946a8,0x50ab18,8);
            timer_accounting_services a=env_accounting(s);timer_accounting_start(&a,object,now);}
    }return !(old&128);
}
static void env_restore(Environment*s,unsigned enabled)
{
    if(!enabled)return;
    if(env_read(s,0x946dc,0xb0380,1)&4){U object=env_read(s,0x946e8,0x50ab18,8);
        if(object){U now=env_clock_ticks(s,0x946f8,0xa50d8,0xa50dc);
            timer_accounting_services a=env_accounting(s);
            timer_accounting_end(&a,now);timer_accounting_phase(&a,0,0);}}
    env_action(s,MAPPER_DAIFCLR,0x94708,2);
}
static U env_mutex_take(Environment*s,U lock)
{
    U owner=env_read(s,0x9bae4,0xd9e28,8),bits=env_read(s,0x9bae8,lock,8)&3;
    U observed=env_read(s,0x9baf8,lock,8);
    if(observed==bits){env_write(s,0x9baf8,lock,8,bits|owner);return 0;}
    if((env_read(s,0x9bb08,lock,8)&~UINT64_C(3))==owner)return 0x20002;
    env_stop(s,4,0x9badc,0xa5ae0,0);return 0;
}
static void env_mutex_drop(Environment*s,U lock,U token)
{
    if((uint32_t)token)return;
    U next=env_read(s,0x9b964,lock,8)&2,owner=env_read(s,0x9b96c,0xd9e28,8);
    if(env_read(s,0x9b97c,lock,8)!=(next|owner))env_stop(s,4,0x9b98c,0xa5954,0);
    env_write(s,0x9b97c,lock,8,next);
}
/*9BF28's registry lookup, with the actual independent spinlock/IRQ token. */
static U env_task_lookup(Environment*s,U index)
{
    unsigned enabled=env_disable(s);
    if(!env_read(s,0x968b8,0x50a5a0,4))env_write(s,0x968d4,0x50a5a0,4,enabled+1);
    U capacity=env_read(s,0x9bf4c,0x50ae18,4),object=0;
    if(index<capacity){U table=env_read(s,0x9bf5c,0x50ae10,8);object=env_read(s,0x9bf60,table+index*8,8);}
    unsigned token=(uint32_t)env_read(s,0x968e0,0x50a5a0,4)-1;
    env_write(s,0x968ec,0x50a5a0,4,0);env_restore(s,token);return object;
}
static U env_account_selector(Environment*s,U index,unsigned mode)
{
    if(mode!=2&&mode!=4)return 0;
    if(!(env_read(s,0xa45c4,0xb0380,4)&mode))return 0;
    if(env_read(s,0xa45d8,0xd9e28,8)==4)return 0;
    U suppressed=env_read(s,0xa45e8,0x50ab08,1);
    if(index!=0x101&&suppressed)return 0;
    U offset=mode==2?0:0x20,object=0,which=index-0xfc;
    if(which<=5){
        U target=0xa462c+4*env_read(s,0xa461c,0xb42f8+which,1);
        switch(target){
        case 0xa462c:object=0x50aba8;break;
        case 0xa4638:object=0x50abe8;break;
        case 0xa4644:object=0x50ab68;break;
        case 0xa4650:{U thread=env_task_lookup(s,index);if(thread)object=env_read(s,0xa4658,thread+0xa8,8);break;}
        case 0xa4660:object=env_read(s,0xa4664,0x50ab18,8);if(suppressed)object=0x50abe8;break;
        case 0xa4678:object=0x50ab28;break;
        default:env_stop(s,4,0xa4628,target,0);
        }
    }else{U thread=env_task_lookup(s,index);if(thread)object=env_read(s,0xa4658,thread+0xa8,8);}
    return object?object+offset:0;
}
static U env_account_snapshot(Environment*s,U object,unsigned exclude,U*started)
{
    U flag=env_read(s,0xa469c,0x50ab09,1),a=env_read(s,0xa46a0,object,8);
    U b=env_read(s,0xa46a4,object+8,8);
    if(exclude)b-=env_read(s,0xa46ac,object+0x10,8);
    U again=env_read(s,0xa46b4,object,8),value=env_read(s,0xa46b8,object+8,8);
    if(exclude)value-=env_read(s,0xa46c0,object+0x10,8);
    U final=env_read(s,0xa46c8,0x50ab09,1);
    if(flag||final||a!=again||b!=value)env_stop(s,4,0xa469c,object,0);
    *started=a;return b;
}
static U env_account_total(Environment*s,U index,unsigned mode)
{
    U token=env_mutex_take(s,0x50a9c8),flags=env_read(s,0xa44c4,0xb0380,4);
    U object=env_account_selector(s,index,mode),value=0;
    if(object){
        unsigned enabled=env_disable(s);U old_fiq=0,start;
        if(flags&8){
            old_fiq=env_action(s,MAPPER_MRS,0xa4540,UINT64_C(0xd53b423b));
            env_action(s,MAPPER_DAIFSET,0xa4544,1);
            (void)env_read(s,0xa4548,object+8,8);(void)env_read(s,0xa454c,object+0x10,8);
            value=env_account_snapshot(s,object,1,&start);
            (void)env_action(s,MAPPER_MRS,0xa4564,UINT64_C(0xd53b4228));
            env_action(s,old_fiq&64?MAPPER_DAIFSET:MAPPER_DAIFCLR,old_fiq&64?0xa4574:0xa456c,1);
        }else value=env_account_snapshot(s,object,0,&start);
        if(start){U now=env_clock_ticks(s,0xa4514,0xa50d8,0xa50dc);value=value-start+now;}
        env_restore(s,enabled);
    }
    env_mutex_drop(s,0x50a9c8,token);return value;
}
static int env_invoke(void*opaque,const service_table_call*call,service_table_callee_result*r)
{
    Environment*s=opaque;s->out->daif=r->daif;
    U target=call->target,a=call->arguments[0],b=call->arguments[1];
    if(target==0x1e190||target==0x1e1c8){
        environment_hook_result h;
        (void)runtime_environment_hook_reference(s->bus,target,a,call->return_pc,s->out->daif,
            s->profile,env_invoke,s,&h);
        s->out->reads+=h.reads;s->out->writes+=h.writes;s->out->daif=h.daif;
        if(h.status||!h.returned)s->out->pending=h.pending;
        *r=(service_table_callee_result){h.value,h.stop,h.missing,h.width,h.daif,h.status,h.returned};return 1;
    }
    U value;
    if(target==0x94644||target==0x99b4c)value=env_timer(s,target,a,b,call->return_pc);
    else if(target==0xa4490||target==0xa46ec){
        value=env_account_total(s,a,(uint32_t)b);
        if(target==0xa46ec){U vt=env_read(s,0xa4704,0xd9d08,8),fn=env_read(s,0xa470c,vt+0x30,8);
            if(fn!=0x99b4c)env_stop(s,4,0xa4710,fn,0);
            value=env_timer(s,fn,0xd9d08,value,call->return_pc);}
    }else if(s->invoke)return s->invoke(s->opaque,call,r);
    else return 0;
    *r=(service_table_callee_result){value,call->return_pc,0,0,s->out->daif,0,1};return 1;
}
static U env_allocate(Environment*s,U size,U ret)
{
    object_registry_result r;
    (void)runtime_object_registry_allocate(s->bus,0x940b4,size,ret,s->out->daif,s->profile,&r);
    s->out->reads+=r.reads;s->out->writes+=r.writes;
    s->out->allocations+=r.allocations;s->out->daif=r.daif;
    if(r.status||!r.returned)env_stop(s,r.status?r.status:4,r.stop,r.missing,r.width);
    return r.value;
}
static U env_pool(Environment*s,U entry,const U args[4],U ret)
{
    environment_pool_result r;
    (void)runtime_environment_pool_reference(s->bus,entry,args,ret,s->out->daif,
        s->profile,env_invoke,s,&r);
    s->out->reads+=r.reads;s->out->writes+=r.writes;
    s->out->allocations+=r.allocations;s->out->daif=r.daif;
    if(r.status||!r.returned){s->out->pending=r.pending;
        env_stop(s,r.status?r.status:4,r.stop,r.missing,r.width);}
    return r.value;
}
/* The native33098 tail call registers exactly the actual tree lock hooks.
 * Its optional first registry allocation uses the current native heap. */
static void env_register_hooks(Environment*s,U tree)
{
    U object=env_read(s,0x330b0,0x508728,8);
    if(!object){
        object=env_allocate(s,0x30,0x330c8);
        env_write(s,0x330d0,object+8,4,0);
        env_write(s,0x330d8,0x508728,8,object);
        env_write(s,0x330dc,object,8,0xd4eb8);
        for(unsigned i=0;i<4;i++)env_write(s,0x330e0,object+0x10+i*8,8,0);
    }
    env_write(s,0x330ec,0x508730,8,0x1e190);
    env_write(s,0x330f4,0x508738,8,0x1e1c8);
    env_write(s,0x330fc,0x508740,8,tree);
}
static void env_resources(Environment*s,U environment)
{
    if(env_read(s,0x1deec,environment+0x68,8))env_stop(s,4,0x1dfec,0x291a4,0);
    U object=env_allocate(s,0x58,0x1df00);
    U args[4]={object,0xb8201,environment,env_read(s,0x1df00,environment+0xd8,8)};
    U pool=env_pool(s,0x34960,args,0x1df14);s->out->pools[2]=pool;
    env_write(s,0x1df14,environment+0x68,8,pool);
    U take[4]={pool};U resource=env_pool(s,0x34a70,take,0x1df1c);
    s->out->heap_resource=resource;env_write(s,0x1df1c,environment+0x40,8,resource);
    if(!resource)env_stop(s,4,0x1df80,0x291a4,0);
    take[0]=env_read(s,0x1df24,environment+0x68,8);
    resource=env_pool(s,0x34a70,take,0x1df2c);s->out->tree_resource=resource;
    env_write(s,0x1df2c,environment+0x48,8,resource);
    if(!resource)env_stop(s,4,0x1dfb4,0x291a4,0);
    env_register_hooks(s,resource);
}
static U env_construct(Environment*s,U environment,unsigned index,U size,U ret,
    U count_pc,U count_offset,unsigned count_width,U name,U entry,U ctor_return)
{
    U object=env_allocate(s,size,ret);
    U args[4]={object,name,environment,env_read(s,count_pc,environment+count_offset,count_width)};
    U value=env_pool(s,entry,args,ctor_return);s->out->pools[index]=value;return value;
}
int runtime_environment_initialize(const mapper_bus*bus,U environment,U ret,U daif,
    unsigned profile,service_table_invoke_fn invoke,void*opaque,environment_result*out)
{
    if(!out)return 4;
    memset(out,0,sizeof(*out));out->environment=environment;out->daif=daif;
    Environment*s=calloc(1,sizeof(*s));
    if(!s){out->status=4;out->stop=0x1dc20;return 4;}
    s->bus=bus;s->out=out;s->invoke=invoke;s->opaque=opaque;s->profile=profile;
    if(!setjmp(s->escape)){
        if(!bus||profile!=ENVIRONMENT_SERIALIZED_SINGLE_PE)env_stop(s,4,0x1dc20,profile,0);
        if(env_read(s,0x1dc30,environment+0x60,8))env_stop(s,4,0x1decc,0x291a4,0);
        U value=env_construct(s,environment,0,0x58,0x1dc44,0x1dc44,0xd0,8,0xb81ea,0x341a0,0x1dc58);
        U old=env_read(s,0x1dc58,environment+0x58,8);
        env_write(s,0x1dc5c,environment+0x60,8,value);
        if(old)env_stop(s,4,0x1decc,0x291a4,0);
        value=env_construct(s,environment,1,0x60,0x1dc6c,0x1dc6c,0xc0,8,0xb81cf,0x2af1c,0x1dc80);
        env_write(s,0x1dc80,environment+0x58,8,value);
        env_resources(s,environment);
        if(env_read(s,0x1dc8c,environment+0x70,8))env_stop(s,4,0x1decc,0x291a4,0);
        value=env_construct(s,environment,3,0x58,0x1dc9c,0x1dc9c,0xe0,8,0xb8256,0x34bf8,0x1dcb0);
        old=env_read(s,0x1dcb0,environment+0x78,8);
        env_write(s,0x1dcb4,environment+0x70,8,value);
        if(old)env_stop(s,4,0x1decc,0x291a4,0);
        value=env_construct(s,environment,4,0x60,0x1dcc4,0x1dcc4,0xe8,8,0xb8271,0x37378,0x1dcd8);
        old=env_read(s,0x1dcd8,environment+0x80,8);
        env_write(s,0x1dcdc,environment+0x78,8,value);
        if(old)env_stop(s,4,0x1decc,0x291a4,0);
        value=env_construct(s,environment,5,0x58,0x1dcec,0x1dcec,0xf8,8,0xb8293,0x3ac14,0x1dd00);
        old=env_read(s,0x1dd00,environment+0x80,8);
        env_write(s,0x1dd04,environment+0x88,8,value);
        if(old)env_stop(s,4,0x1decc,0x291a4,0);
        value=env_construct(s,environment,6,0xd8,0x1dd14,0x1dd14,0xf0,4,0xb828a,0x37e98,0x1dd28);
        env_write(s,0x1dd2c,environment+0x80,8,value);
        if(env_read(s,0x1dd30,0x5085c0,8))env_stop(s,4,0x1dd60,0x291a4,0);
        /*3464C's &output is callee-private scratch. The pool API returns
         * that produced resource separately from its native W0 status. */
        U semaphore_pool=env_read(s,0x1dd7c,0x508760,8);
        environment_pool_result take;
        (void)runtime_environment_pool_take(bus,semaphore_pool,0x1dd84,out->daif,
            profile,env_invoke,s,&take);
        out->reads+=take.reads;out->writes+=take.writes;out->allocations+=take.allocations;
        out->daif=take.daif;
        if(take.status||!take.returned){out->pending=take.pending;
            env_stop(s,take.status?take.status:4,take.stop,take.missing,take.width);}
        value=take.resource;out->print_lock=value;
        env_write(s,0x1dd88,0x5085c0,8,value);
        if(!value)env_stop(s,4,0x1ddcc,0x291a4,0);
        runtime_sync_result sync;
        (void)runtime_sync_reference(bus,value,0x1dd94,out->daif,profile,&sync);
        out->reads+=sync.reads;out->writes+=sync.writes;out->daif=sync.daif;
        if(sync.status||!sync.returned)env_stop(s,sync.status?sync.status:4,sync.stop,sync.missing,sync.width);
        out->value=sync.value;out->stop=ret;out->returned=1;
    }
    free(s);return out->status;
}
