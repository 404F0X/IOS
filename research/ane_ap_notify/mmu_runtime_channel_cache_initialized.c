#include "mmu_runtime_channel_cache_initialized.h"
#include <string.h>
typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;channel_cache_initialized_result *out;
    service_table_invoke_fn invoke;void *opaque;
} Bridge;
static int cache_invoke(void*opaque,const service_table_call*call,service_table_callee_result*out){
    Bridge*b=opaque;
    if(call->target==0x959ac||call->target==0xa53b8||call->target==0x93060||call->target==0x95974){
        channel_cache_state_result*r=&b->out->maintenance;
        runtime_channel_cache_state_reference(b->bus,call->target,call->arguments,call->return_pc,r);
        b->out->maintenance_calls++;
        b->out->reads+=r->reads;b->out->writes+=r->writes;b->out->actions+=r->actions;
        *out=(service_table_callee_result){.value=r->value,.stop=r->stop,.missing=r->missing,
            .width=r->width,.daif=out->daif,.status=r->status,.returned=r->returned};
        return !r->status&&r->returned;
    }
    if(b->invoke)return b->invoke(b->opaque,call,out);
    out->status=4;out->stop=call->target;out->missing=call->target;return 0;
}
int runtime_channel_cache_initialized_reference(const mapper_bus*bus,U environment,
    const U callbacks[8],U entry,const U registers[31],U sp,U ret,U daif,
    unsigned profile,service_table_invoke_fn invoke,void*opaque,channel_cache_initialized_result*out){
    if(!out)return 4;
    memset(out,0,sizeof(*out));out->daif=daif;
    runtime_channel_cache_state_reference(bus,0x94ac0,0,0x94c24,&out->cache);
    channel_cache_state_result*c=&out->cache;
    out->value=c->value;out->stop=c->stop;out->missing=c->missing;out->width=c->width;
    out->reads=c->reads;out->writes=c->writes;out->actions=c->actions;out->status=c->status;
    if(c->status||!c->returned)return out->status;
    out->cache_completed=1;out->initialized_entered=1;
    Bridge bridge={bus,out,invoke,opaque};
    runtime_channel_published_initialized_reference(bus,environment,callbacks,entry,registers,sp,ret,
        daif,profile,cache_invoke,&bridge,&out->initialized);
    channel_published_initialized_result*i=&out->initialized;
    out->value=i->value;out->stop=i->stop;out->missing=i->missing;out->width=i->width;out->daif=i->daif;
    out->reads+=i->reads;out->writes+=i->writes;out->actions+=i->actions;
    out->status=i->status;out->returned=i->returned;return out->status;
}
