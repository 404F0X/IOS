#include "mmu_runtime_ipi_manager.h"
#include "mmu_runtime_environment_hooks.h"
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;ipi_manager_result *out;
    service_table_invoke_fn invoke;void *opaque;U return_pc;jmp_buf escape;
} IPIManager;
static void ipi_stop(IPIManager*s,unsigned status,U pc,U missing,U width)
{s->out->status=status;s->out->stop=pc;s->out->missing=missing;s->out->width=width;longjmp(s->escape,1);}
static U ipi_read(IPIManager*s,U pc,U address,unsigned width)
{
    U value=0;
    if(!s->bus||!s->bus->read||!s->bus->read(s->bus->opaque,pc,address,width,&value))ipi_stop(s,1,pc,address,width);
    s->out->reads++;return width<8?value&((UINT64_C(1)<<(width*8))-1):value;
}
static void ipi_write(IPIManager*s,U pc,U address,unsigned width,U value)
{
    if(width<8)value&=(UINT64_C(1)<<(width*8))-1;
    if(!s->bus||!s->bus->write||!s->bus->write(s->bus->opaque,pc,address,width,value))ipi_stop(s,2,pc,address,width);
    s->out->writes++;
}
static int ipi_invoke(void*opaque,const service_table_call*c,service_table_callee_result*r)
{
    IPIManager*s=opaque;
    if(c->target==0x1e190||c->target==0x1e1c8){
        environment_hook_result hook;
        (void)runtime_environment_hook_reference(s->bus,c->target,c->arguments[0],c->return_pc,
            s->out->daif,ENVIRONMENT_HOOK_SERIALIZED_SINGLE_PE,s->invoke,s->opaque,&hook);
        s->out->reads+=hook.reads;s->out->writes+=hook.writes;s->out->actions+=hook.actions;
        *r=(service_table_callee_result){.value=hook.value,.stop=hook.stop,.missing=hook.missing,
            .width=hook.width,.daif=hook.daif,.status=hook.status,.returned=hook.returned};
        if(hook.status||!hook.returned)s->out->pending=hook.pending;
        return !hook.status&&hook.returned;
    }
    s->out->pending=*c;return s->invoke?s->invoke(s->opaque,c,r):0;
}
static U ipi_callee(IPIManager*s,const object_registry_result*r)
{
    s->out->reads+=r->reads;s->out->writes+=r->writes;s->out->actions+=r->actions;
    s->out->allocations+=r->allocations;s->out->daif=r->daif;
    if(r->status||!r->returned){
        if(r->pending.target)s->out->pending=r->pending;
        ipi_stop(s,r->status?r->status:4,r->stop,r->missing,r->width);
    }return r->value;
}
int runtime_ipi_manager_reference(const mapper_bus*bus,U entry,const U arguments[4],U ret,U daif,unsigned profile,
    service_table_invoke_fn invoke,void*opaque,ipi_manager_result*out)
{
    if(!out)return 4;
    memset(out,0,sizeof(*out));out->daif=daif;
    IPIManager*s=calloc(1,sizeof(*s));if(!s){out->status=4;out->stop=entry;return 4;}
    *s=(IPIManager){.bus=bus,.out=out,.invoke=invoke,.opaque=opaque,.return_pc=ret};
    if(!setjmp(s->escape)){
        if(!bus||!arguments||profile!=IPI_MANAGER_SERIALIZED_SINGLE_PE)ipi_stop(s,4,entry,profile,0);
        U object=arguments[0],name=arguments[1],config=arguments[2];uint32_t flag=(uint32_t)arguments[3];
        object_registry_result r;
        if(entry==0x7cc8){
            config=arguments[0];
            (void)runtime_object_registry_allocate(bus,0x940b4,0x50,0x7cd0,out->daif,1,&r);
            object=ipi_callee(s,&r);flag=(uint32_t)ipi_read(s,0x7cd0,config+0x1b8,1);name=0xb4718;
        }else if(entry!=0x89d8&&entry!=0x28340)ipi_stop(s,4,entry,entry,0);
        out->config=config;out->flag=flag;
        U base_args[4]={object,name,config,0};
        (void)runtime_object_registry_reference(bus,0x323c4,base_args,0x2834c,out->daif,1,ipi_invoke,s,&r);
        object=ipi_callee(s,&r);ipi_write(s,0x28358,object,8,0xd4ab0);
        ipi_write(s,0x28360,0x5085e0,8,object);
        if(entry!=0x28340){
            ipi_write(s,0x89fc,object,8,0xd41f8);ipi_write(s,0x8a14,object+0x40,8,UINT64_C(0x501880000));
            ipi_write(s,0x8a28,object+0x48,4,flag?0x4000:0xc000);
            ipi_write(s,0x8a28,object+0x4c,4,flag?0x10000:0x8000);
        }
        if(entry==0x7cc8)ipi_write(s,0x7ce4,config+0x110,8,object);
        out->value=object;out->stop=entry==0x7cc8?0x7ce8:s->return_pc;out->returned=1;
    }
    free(s);return(int)out->status;
}
