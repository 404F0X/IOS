#include "mmu_runtime_channel_irq.h"
#define runtime_environment_hook_reference channel_irq_hook_internal
#define environment_hook_timer_internal channel_irq_timer_internal
#define environment_hook_phase_internal channel_irq_phase_internal
#define environment_hook_accounting_start_internal channel_irq_account_start_internal
#define environment_hook_accounting_end_internal channel_irq_account_end_internal
#define get channel_irq_timer_get
#define put channel_irq_timer_put
#include "mmu_runtime_environment_hooks.c"
#undef get
#undef put
#undef runtime_environment_hook_reference
#undef environment_hook_timer_internal
#undef environment_hook_phase_internal
#undef environment_hook_accounting_start_internal
#undef environment_hook_accounting_end_internal
static U irq_external(EnvironmentHook*s,U pc,U target,const U a[8],U mask,U ret){
    service_table_call*c=&s->out->pending;
    *c=(service_table_call){.pc=pc,.target=target,.defined_argument_mask=mask,.return_pc=ret};
    memcpy(c->arguments,a,8*sizeof(U));service_table_callee_result r={.status=4,.stop=target,.missing=target,.daif=s->out->daif};
    if(s->invoke)s->invoke(s->opaque,c,&r);
    s->out->daif=r.daif;if(r.status||!r.returned)eh_stop(s,r.status?r.status:4,r.stop,r.missing,r.width);
    memset(c,0,sizeof(*c));return r.value;
}
static U irq_register(EnvironmentHook*s,const U r[31],channel_irq_result*out){
    U manager=r[0];uint32_t source=(uint32_t)r[1];out->manager=manager;out->source=source;
    uint32_t lines=(uint32_t)eh_read(s,0x27da0,manager+0x40,4);
    if((int32_t)source>=(int32_t)(lines<<5)){
        U a[8]={0xb9fec,0xb9b66,0x55,0xba016};
        (void)irq_external(s,0x27e94,0x291a4,a,15,0x27e98);
        U b[8]={0xba016};(void)irq_external(s,0x27ea0,0x9f270,b,1,0x27ea4);
        eh_stop(s,4,0x27ea4,0x27ea4,0);
    }
    U banks=eh_read(s,0x27dac,manager+0x48,8);
    U slot=banks+(U)((int64_t)((int32_t)source>>5)*0x2b08)+(source&31)*UINT64_C(0x158);
    out->slot=slot;unsigned enabled=eh_disable(s);
    U flags=eh_read(s,0x27ddc,slot+0x140,4),value;
    if((uint32_t)r[5]){
        eh_write(s,0x27de8,slot+0x148,8,r[2]);eh_write(s,0x27de8,slot+0x150,8,r[3]);
        eh_write(s,0x27df0,slot+0x140,4,flags|1);value=1;
    }else{
        U item=eh_read(s,0x27df8,slot+0x120,8);out->record=item;
        eh_write(s,0x27e00,slot+0x140,4,flags&~UINT64_C(1));
        if(item){
            U next=eh_read(s,0x27e08,item+8,8),count=eh_read(s,0x27e10,slot+0x130,8);
            value=eh_read(s,0x27e14,item,4);eh_write(s,0x27e18,slot+0x120,8,next);
            eh_write(s,0x27e24,item+0x20,8,r[3]);eh_write(s,0x27e24,item+0x28,8,0);
            eh_write(s,0x27e28,slot+0x130,8,count+1);
            eh_write(s,0x27e30,item+0x10,8,(uint32_t)r[4]?0:r[2]);
            eh_write(s,0x27e30,item+0x18,8,(uint32_t)r[4]?r[2]:0);
            U active=eh_read(s,0x27e34,slot+0x128,8);
            eh_write(s,0x27e38,slot+0x128,8,item);eh_write(s,0x27e3c,item+8,8,active);
        }else value=0;
    }
    eh_restore(s,enabled);return value;
}
int runtime_channel_irq_reference(const mapper_bus*bus,U entry,const U registers[31],U ret,U daif,unsigned profile,
    service_table_invoke_fn invoke,void*opaque,channel_irq_result*out){
    if(!out)return 4;
    memset(out,0,sizeof(*out));out->hooks.daif=daif;
    EnvironmentHook state={.bus=bus,.out=&out->hooks,.invoke=invoke,.opaque=opaque},*s=&state;
    if(!setjmp(s->escape)){
        if(entry!=0x27d88||!registers||profile!=1)eh_stop(s,4,entry,entry,0);
        out->value=irq_register(s,registers,out);out->stop=ret;out->returned=1;
    }
    environment_hook_result*h=&out->hooks;
    out->status=h->status;if(h->status){out->stop=h->stop;out->missing=h->missing;out->width=h->width;}
    out->daif=h->daif;out->reads=h->reads;out->writes=h->writes;out->actions=h->actions;return out->status;
}
