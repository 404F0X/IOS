#include "mmu_runtime_channel_initialized.h"
#include <string.h>
typedef mapper_word U;
int runtime_channel_initialized_reference(const mapper_bus*bus,U environment,
    U entry,const U registers[31],U sp,U ret,U daif,unsigned profile,
    service_table_invoke_fn invoke,void*opaque,channel_initialized_result*out)
{
    if(!out)return 4;
    memset(out,0,sizeof(*out));
    runtime_channel_all_pools_bootstrap_reference(bus,environment,0x1dce0,daif,
        profile,invoke,opaque,&out->producer);
    const channel_pool_bootstrap_result*p=&out->producer.pools;
    out->reads=p->reads;out->writes=p->writes;out->actions=p->actions;
    out->value=p->value;out->stop=p->stop;out->missing=p->missing;out->width=p->width;
    out->daif=p->daif;out->status=p->status;
    if(p->status||!p->returned)return(int)out->status;
    out->producer_completed=1;out->consumer_entered=1;
    runtime_channel_connected_reference(bus,entry,registers,sp,ret,p->daif,
        profile,invoke,opaque,&out->consumer);
    const channel_handshake_result*c=&out->consumer.host.base;
    out->reads+=out->consumer.reads;out->writes+=out->consumer.writes;out->actions+=out->consumer.actions;
    out->value=c->value;out->stop=c->stop;out->missing=c->missing;out->width=c->width;
    out->daif=c->daif;out->status=c->status;out->returned=c->returned;
    return(int)out->status;
}
int runtime_channel_aligned_initialized_reference(const mapper_bus*bus,U environment,
    U entry,const U registers[31],U sp,U ret,U daif,unsigned profile,
    service_table_invoke_fn invoke,void*opaque,channel_aligned_initialized_result*out)
{
    if(!out)return 4;
    memset(out,0,sizeof(*out));out->daif=daif;
    runtime_channel_alignment_reference(bus,0x2b86c,0x2b878,&out->alignment);
    const channel_alignment_result*a=&out->alignment;
    out->value=a->value;out->stop=a->stop;out->missing=a->missing;out->width=a->width;
    out->reads=a->reads;out->writes=a->writes;out->status=a->status;
    if(a->status||!a->returned)return(int)out->status;
    out->alignment_completed=1;out->initialized_entered=1;
    runtime_channel_initialized_reference(bus,environment,entry,registers,sp,ret,daif,
        profile,invoke,opaque,&out->initialized);
    const channel_initialized_result*i=&out->initialized;
    out->value=i->value;out->stop=i->stop;out->missing=i->missing;out->width=i->width;out->daif=i->daif;
    out->reads+=i->reads;out->writes+=i->writes;out->actions=i->actions;
    out->status=i->status;out->returned=i->returned;return(int)out->status;
}
int runtime_channel_published_initialized_reference(const mapper_bus*bus,U environment,
    const U callback_registers[8],U entry,const U registers[31],U sp,U ret,U daif,
    unsigned profile,service_table_invoke_fn invoke,void*opaque,channel_published_initialized_result*out)
{
    if(!out)return 4;
    memset(out,0,sizeof(*out));out->daif=daif;
    runtime_channel_alignment_reference(bus,0x2b86c,0x2b878,&out->alignment);
    const channel_alignment_result*a=&out->alignment;
    out->value=a->value;out->stop=a->stop;out->missing=a->missing;out->width=a->width;
    out->reads=a->reads;out->writes=a->writes;out->status=a->status;
    if(a->status||!a->returned)return(int)out->status;
    out->alignment_completed=1;
    runtime_channel_all_pools_bootstrap_reference(bus,environment,0x1dce0,daif,profile,invoke,opaque,&out->producer);
    const channel_pool_bootstrap_result*p=&out->producer.pools;
    out->value=p->value;out->stop=p->stop;out->missing=p->missing;out->width=p->width;out->daif=p->daif;
    out->reads+=p->reads;out->writes+=p->writes;out->actions=p->actions;out->status=p->status;
    if(p->status||!p->returned)return(int)out->status;
    out->producer_completed=1;
    runtime_channel_callbacks_reference(bus,0x7314,callback_registers,0x7370,&out->callbacks);
    const channel_callbacks_result*b=&out->callbacks;
    out->value=b->value;out->stop=b->stop;out->missing=b->missing;out->width=b->width;
    out->writes+=b->writes;out->status=b->status;
    if(b->status||!b->returned)return(int)out->status;
    out->callbacks_completed=1;out->consumer_entered=1;
    runtime_channel_connected_reference(bus,entry,registers,sp,ret,p->daif,profile,invoke,opaque,&out->consumer);
    const channel_handshake_result*c=&out->consumer.host.base;
    out->value=c->value;out->stop=c->stop;out->missing=c->missing;out->width=c->width;out->daif=c->daif;
    out->reads+=out->consumer.reads;out->writes+=out->consumer.writes;out->actions+=out->consumer.actions;
    out->status=c->status;out->returned=c->returned;return(int)out->status;
}
