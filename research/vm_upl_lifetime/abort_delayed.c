#include "abort_delayed.h"
#include <string.h>
typedef mapper_word U;
typedef struct {
    const mapper_bus*bus;U sp;service_table_invoke_fn next;void*opaque;upl_abort_delayed_result*out;
} Link;
static int invoke(void*opaque,const service_table_call*c,service_table_callee_result*out)
{
    Link*l=opaque;
    if(c->target!=UINT64_C(0xfffffe000811097c)){
        if(l->next)return l->next(l->opaque,c,out);
        *out=(service_table_callee_result){.status=4,.stop=c->target,.missing=c->target};return 0;
    }
    U r[31]={0};memcpy(r,c->arguments,sizeof(c->arguments));r[30]=c->return_pc;
    l->out->delayed_entered=1;upl_delayed_work_result*d=&l->out->delayed;
    upl_delayed_work_reference(l->bus,c->target,r,l->sp,UPL_DELAYED_STRICT_ARCH,l->next,l->opaque,d);
    *out=(service_table_callee_result){.value=d->value,.stop=d->stop,.missing=d->missing,
        .width=d->width,.status=d->status,.returned=d->returned};
    return !d->status&&d->returned;
}
int upl_abort_delayed_reference(const mapper_bus*bus,const U r[31],U sp,
    service_table_invoke_fn next,void*opaque,upl_abort_delayed_result*out)
{
    if(!out)return 4;
    memset(out,0,sizeof(*out));Link link={bus,sp,next,opaque,out};
    int status=upl_abort_finish_reference(bus,UINT64_C(0xfffffe00081000f0),r,sp,invoke,&link,&out->caller);
    out->reads=out->caller.reads+out->delayed.reads;
    out->writes=out->caller.writes+out->delayed.writes;out->actions=out->delayed.actions;
    return status;
}
