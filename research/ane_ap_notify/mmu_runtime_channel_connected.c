#include "mmu_runtime_channel_connected.h"
#include "mmu_runtime_channel_objects.h"
#include "mmu_runtime_memory_release.h"
#include <string.h>
typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;const U *initial;U caller_return;unsigned profile;
    service_table_invoke_fn invoke;void *opaque;channel_connected_result *out;
    U caller_sp,daif,object_reads,object_writes,object_actions;
} Connection;
static void export_tail(channel_host_tail_result*r,const channel_ipc_result*c)
{
    r->pending=c->pending;r->value=c->value;r->stop=c->stop;r->missing=c->missing;
    r->width=c->width;r->daif=c->daif;r->status=c->status;r->returned=c->returned;
    r->reads+=c->reads;r->writes+=c->writes;r->actions+=c->actions;
}
static int connected_invoke(void*opaque,const service_table_call*call,
                            service_table_callee_result*out)
{
    Connection*c=opaque;
    U incoming_daif=out->daif;
    if(call->target==0x1e190||call->target==0x1e1c8){
        environment_hook_result*r=&c->out->registry_hook;
        c->out->registry_hook_calls++;
        (void)runtime_environment_hook_reference(c->bus,call->target,
            call->arguments[0],call->return_pc,incoming_daif,c->profile,
            connected_invoke,c,r);
        c->object_reads+=r->reads;c->object_writes+=r->writes;
        c->object_actions+=r->actions;c->daif=r->daif;
        *out=(service_table_callee_result){r->value,r->stop,r->missing,r->width,
            r->daif,r->status,r->returned};
        return 1;
    }
    if((call->target==0x32c7c&&call->pc==0x6f58)||
       (call->target==0x6be0&&call->pc==0x6f7c)){
        U x[31];memcpy(x,c->initial,sizeof(x));
        for(unsigned j=0;j<8;j++)if(call->defined_argument_mask&((U)1<<j))x[j]=call->arguments[j];
        channel_ipc_result*r=call->target==0x32c7c?&c->out->formatter:&c->out->object;
        c->out->object_calls++;
        (void)runtime_channel_objects_reference(c->bus,call->target,x,c->caller_sp-0xd0,
            call->return_pc,incoming_daif,c->profile,connected_invoke,c,r);
        c->object_reads+=r->reads;c->object_writes+=r->writes;c->object_actions+=r->actions;
        c->daif=r->daif;
        *out=(service_table_callee_result){r->value,r->stop,r->missing,r->width,r->daif,r->status,r->returned};
        return 1;
    }
    if(call->target==0x93b4c&&(call->pc==0x71ec||call->pc==0x71f4)){
        channel_ipc_result*r=&c->out->released;c->out->release_calls++;
        (void)runtime_memory_release_reference(c->bus,call->arguments[0],call->return_pc,
            incoming_daif,c->profile,connected_invoke,c,r);
        c->object_reads+=r->reads;c->object_writes+=r->writes;c->object_actions+=r->actions;
        c->daif=r->daif;
        *out=(service_table_callee_result){r->value,r->stop,r->missing,r->width,r->daif,r->status,r->returned};
        return 1;
    }
    if(c->invoke)return c->invoke(c->opaque,call,out);
    *out=(service_table_callee_result){.status=4,.stop=call->target,
        .missing=call->target,.daif=c->daif};return 0;
}
static int connected_tail(void*opaque,const channel_host_tail_call*call,
                          channel_host_tail_result*tail)
{
    Connection*c=opaque;channel_connected_result*r=c->out;U x[31];
    c->caller_sp=call->sp;c->daif=call->daif;
    memcpy(x,c->initial,sizeof(x));x[0]=call->mapper;x[1]=call->physical;x[2]=call->length;
    r->mapping_entered=1;
    (void)runtime_channel_ipc_reference(c->bus,0x2c920,x,call->sp,0x7984,call->daif,
        c->profile,connected_invoke,c,&r->mapping);
    export_tail(tail,&r->mapping);
    if(r->mapping.status||!r->mapping.returned)return 1;
    /* The continuation consumes these defined live values plus actual caller
     * SP+38/+44/+48. Callee-private spills stay inside each function ABI. */
    memcpy(x,c->initial,sizeof(x));x[0]=r->mapping.value;x[20]=call->gpio_slot;x[27]=call->physical;
    r->caller_entered=1;c->daif=r->mapping.daif;
    (void)runtime_channel_ipc_reference(c->bus,0x7984,x,call->sp,c->caller_return,
        r->mapping.daif,c->profile,connected_invoke,c,&r->caller);
    export_tail(tail,&r->caller);tail->reads+=c->object_reads;
    tail->writes+=c->object_writes;tail->actions+=c->object_actions;return 1;
}
int runtime_channel_connected_reference(const mapper_bus*bus,U entry,const U registers[31],
    U sp,U caller_return,U daif,unsigned profile,service_table_invoke_fn invoke,
    void*opaque,channel_connected_result*out)
{
    if(!out)return 4;
    memset(out,0,sizeof(*out));
    Connection c={.bus=bus,.initial=registers,.caller_return=caller_return,.profile=profile,
        .invoke=invoke,.opaque=opaque,.out=out};
    int status=runtime_channel_host_with_tail_reference(bus,entry,registers,sp,daif,
        profile,invoke,opaque,connected_tail,&c,&out->host);
    out->reads=out->host.base.reads;out->writes=out->host.base.writes;
    out->actions=out->host.base.actions;return status;
}
