#include "mmu_runtime_rtos_timer.h"
#include <stdlib.h>
/* Source-level reuse of the actual tree hook, IRQ and timer/accounting
 * algorithms. Private exports allow composition beside the ordinary module.
 * No saved heap, clock result, CPU bank or target write list is imported. */
#define runtime_environment_hook_reference rtos_environment_hook_internal
#define environment_hook_timer_internal rtos_timer_internal
#define environment_hook_phase_internal rtos_accounting_phase_internal
#define environment_hook_accounting_start_internal rtos_accounting_start_internal
#define environment_hook_accounting_end_internal rtos_accounting_end_internal
#include "mmu_runtime_environment_hooks.c"
#undef environment_hook_accounting_end_internal
#undef environment_hook_accounting_start_internal
#undef environment_hook_phase_internal
#undef environment_hook_timer_internal
#undef runtime_environment_hook_reference

typedef struct {
    EnvironmentHook h;environment_hook_result hook;rtos_timer_result *out;
    service_table_invoke_fn invoke;void *opaque;unsigned profile;
} RtosTimer;
static void rt_stop(RtosTimer*s,unsigned status,U pc,U missing,U width)
{eh_stop(&s->h,status,pc,missing,width);}
static int rt_invoke(void*opaque,const service_table_call*call,service_table_callee_result*callee)
{
    RtosTimer*s=opaque;
    if(call->target==0x1e190||call->target==0x1e1c8){
        environment_hook_result r;
        (void)rtos_environment_hook_internal(s->h.bus,call->target,call->arguments[0],
            call->return_pc,s->hook.daif,s->profile,rt_invoke,s,&r);
        s->out->reads+=r.reads;s->out->writes+=r.writes;s->out->actions+=r.actions;
        s->hook.daif=r.daif;
        *callee=(service_table_callee_result){.value=r.value,.stop=r.stop,.missing=r.missing,
            .width=r.width,.daif=r.daif,.status=r.status,.returned=r.returned};
        if(r.status||!r.returned)s->out->pending=r.pending;
        return r.returned&&!r.status;
    }
    if(s->invoke)return s->invoke(s->opaque,call,callee);
    s->out->pending=*call;*callee=(service_table_callee_result){.stop=call->target,
        .daif=s->hook.daif,.status=4};return 0;
}
static U rt_allocate(RtosTimer*s,U return_pc)
{
    object_registry_result r;
    (void)runtime_object_registry_allocate(s->h.bus,0x940b4,0xb8,return_pc,s->hook.daif,s->profile,&r);
    s->out->reads+=r.reads;s->out->writes+=r.writes;s->out->allocations+=r.allocations;s->hook.daif=r.daif;
    if(r.status||!r.returned)rt_stop(s,r.status?r.status:4,r.stop,r.missing,r.width);
    return r.value;
}
static U rt_construct(RtosTimer*s,U object,U name,U period,U frequency,unsigned master)
{
    U args[4]={object,name,0,period};object_registry_result r;
    (void)runtime_object_registry_reference(s->h.bus,0x323c4,args,0x3ada4,s->hook.daif,
        s->profile,rt_invoke,s,&r);
    s->out->reads+=r.reads;s->out->writes+=r.writes;s->out->allocations+=r.allocations;s->hook.daif=r.daif;
    if(r.status||!r.returned){s->out->pending=r.pending;rt_stop(s,r.status?r.status:4,r.stop,r.missing,r.width);}
    object=r.value;
    eh_write(&s->h,0x3ada8,object+0x40,8,(uint32_t)period|((U)(uint32_t)frequency<<32));
    eh_write(&s->h,0x3adb0,object+0x48,4,0);eh_write(&s->h,0x3adb4,object,8,0xd5248);
    eh_write(&s->h,0x3adb8,object+0x60,8,0);
    if(master)eh_write(&s->h,0x3adc4,0x5087b8,8,object);
    else{
        unsigned enabled=eh_disable(&s->h);
        eh_write(&s->h,0x3ade8,object+0x90,8,0x3ae14);eh_write(&s->h,0x3ade8,object+0x98,8,object);
        eh_restore(&s->h,enabled);eh_write(&s->h,0x3adf4,object+0xa0,1,0);
        eh_write(&s->h,0x3adfc,object+0x4c,4,1000000);
    }
    eh_write(&s->h,0x9064,object,8,0xd42b0);return object;
}
int runtime_rtos_timer_initialize(const mapper_bus*bus,U config,U daif,unsigned profile,
    service_table_invoke_fn invoke,void*opaque,rtos_timer_result*out)
{
    if(!out)return 4;
    memset(out,0,sizeof(*out));out->config=config;out->daif=daif;
    RtosTimer*s=calloc(1,sizeof(*s));if(!s){out->status=4;out->stop=0x7ce8;return 4;}
    s->out=out;s->invoke=invoke;s->opaque=opaque;s->profile=profile;s->hook.daif=daif;
    s->h=(EnvironmentHook){.bus=bus,.out=&s->hook,.invoke=rt_invoke,.opaque=s};
    if(!setjmp(s->h.escape)){
        if(!bus||profile!=RTOS_TIMER_SERIALIZED_SINGLE_PE)rt_stop(s,4,0x7ce8,profile,0);
        U object=rt_allocate(s,0x7cf0);
        object=rt_construct(s,object,0xb4723,0x64,UINT64_C(1000000000),1);out->rtos_timer=object;
        if(eh_read(&s->h,0x7d14,config+0x128,8)){
            object=rt_allocate(s,0x7d24);object=rt_construct(s,object,0xb472d,0x64,UINT64_C(1000000000),0);
            out->gp_timer=object;U slot=eh_read(&s->h,0x7d48,config+0x120,8);eh_write(&s->h,0x7d4c,slot,8,object);
            slot=eh_read(&s->h,0x7d50,config+0x120,8);
            if(!eh_read(&s->h,0x7d54,slot,8))rt_stop(s,4,0x7e60,0x291a4,0);
        }
        out->value=object;out->stop=0x7d5c;out->returned=1;
    }
    out->reads+=s->hook.reads;out->writes+=s->hook.writes;out->actions+=s->hook.actions;out->daif=s->hook.daif;
    if(s->hook.status){out->status=s->hook.status;out->stop=s->hook.stop;out->missing=s->hook.missing;out->width=s->hook.width;
        if(s->hook.pending.target)out->pending=s->hook.pending;}
    free(s);return(int)out->status;
}
