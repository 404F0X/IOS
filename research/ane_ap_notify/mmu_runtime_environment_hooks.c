#include "mmu_runtime_environment_hooks.h"
#include <string.h>
#include <setjmp.h>
#define runtime_timer_reference environment_hook_timer_internal
#define timer_accounting_phase environment_hook_phase_internal
#define timer_accounting_start environment_hook_accounting_start_internal
#define timer_accounting_end environment_hook_accounting_end_internal
#include "mmu_runtime_timer.c"
#undef runtime_timer_reference
#undef timer_accounting_phase
#undef timer_accounting_start
#undef timer_accounting_end

typedef struct {
    const mapper_bus *bus;environment_hook_result *out;
    service_table_invoke_fn invoke;void *opaque;jmp_buf escape;
} EnvironmentHook;
static void eh_stop(EnvironmentHook*s,unsigned status,U pc,U missing,U width)
{s->out->status=status;s->out->stop=pc;s->out->missing=missing;s->out->width=width;longjmp(s->escape,1);}
static U eh_read(EnvironmentHook*s,U pc,U address,unsigned width)
{
    U value=0;
    if(!s->bus||!s->bus->read||!s->bus->read(s->bus->opaque,pc,address,width,&value))eh_stop(s,1,pc,address,width);
    s->out->reads++;return width<8?value&((UINT64_C(1)<<(width*8))-1):value;
}
static void eh_write(EnvironmentHook*s,U pc,U address,unsigned width,U value)
{
    if(width<8)value&=(UINT64_C(1)<<(width*8))-1;
    if(!s->bus||!s->bus->write||!s->bus->write(s->bus->opaque,pc,address,width,value))eh_stop(s,2,pc,address,width);
    s->out->writes++;
}
static U eh_action(EnvironmentHook*s,unsigned kind,U pc,U operand)
{
    U value=0;
    if(!s->bus->action||!s->bus->action(s->bus->opaque,kind,pc,operand,&value))eh_stop(s,3,pc,operand,8);
    s->out->actions++;
    if(kind==MAPPER_MRS&&(operand&~UINT64_C(31))==UINT64_C(0xd53b4220))s->out->daif=value;
    if(kind==MAPPER_DAIFSET)s->out->daif|=operand<<6;
    if(kind==MAPPER_DAIFCLR)s->out->daif&=~(operand<<6);
    return value;
}
static U eh_invoke(EnvironmentHook*s,U pc,U target,U a,U b,U return_pc)
{
    service_table_call*c=&s->out->pending;memset(c,0,sizeof(*c));
    c->pc=pc;c->target=target;c->arguments[0]=a;c->arguments[1]=b;c->defined_argument_mask=3;c->return_pc=return_pc;
    service_table_callee_result r={.stop=target,.daif=s->out->daif,.status=4};
    if(!s->invoke||!s->invoke(s->opaque,c,&r)||!r.returned||r.status){
        s->out->daif=r.daif;eh_stop(s,r.status?r.status:4,r.stop,r.missing,r.width);}
    s->out->daif=r.daif;memset(c,0,sizeof(*c));return r.value;
}
static U eh_take(EnvironmentHook*s,U lock)
{
    U owner=eh_read(s,0x9bae4,0xd9e28,8),old=eh_read(s,0x9bae8,lock,8),expected=old&3;
    s->out->owner=owner;
    if(eh_read(s,0x9baf8,lock,8)==expected){eh_write(s,0x9baf8,lock,8,owner|expected);return 0;}
    if((eh_read(s,0x9bb08,lock,8)&~UINT64_C(3))==owner)return 0x20002;
    eh_stop(s,4,0xa5ae0,lock,8);return 0;
}
static U eh_drop(EnvironmentHook*s,U lock)
{
    U old=eh_read(s,0x9b964,lock,8),owner=eh_read(s,0x9b96c,0xd9e28,8),next=old&2;
    if(eh_read(s,0x9b97c,lock,8)!=(owner|next))eh_stop(s,4,0x9b98c,0xa5954,0);
    eh_write(s,0x9b97c,lock,8,next);return 0;
}
static int eh_timer_read(void*opaque,U pc,U address,unsigned width,U*value)
{*value=eh_read(opaque,pc,address,width);return 1;}
static int eh_timer_write(void*opaque,U pc,U address,unsigned width,U value)
{eh_write(opaque,pc,address,width,value);return 1;}
static int eh_timer_arch(void*opaque,U pc,unsigned reg,U*value)
{
    EnvironmentHook*s=opaque;
    if(pc!=0x94644||reg!=TIMER_CNTPCT_EL0)eh_stop(s,4,pc,reg,8);
    *value=eh_action(s,MAPPER_MRS,pc,UINT64_C(0xd53be028));return 1;
}
static U eh_ticks(EnvironmentHook*s,U vptr_pc,U slot_pc,U call_pc)
{
    U vt=eh_read(s,vptr_pc,0xd9d08,8),entry=eh_read(s,slot_pc,vt+0x18,8);
    if(entry!=0x94644)eh_stop(s,4,call_pc,entry,0);
    timer_result r;int status=environment_hook_timer_internal(entry,0xd9d08,0,0,0,call_pc+4,s->out->daif,
        eh_timer_read,eh_timer_write,eh_timer_arch,s,&r);
    if(status)eh_stop(s,status==TIMER_MISSING_ARCH?3:4,r.stop,r.missing,r.missing_size);
    return r.value;
}
static U eh_account_read(void*opaque,U pc,U address,unsigned width)
{return eh_read(opaque,pc,address,width);}
static void eh_account_write(void*opaque,U pc,U address,unsigned width,U value)
{eh_write(opaque,pc,address,width,value);}
static U eh_account_ticks(void*opaque,U vptr_pc,U slot_pc,U call_pc)
{return eh_ticks(opaque,vptr_pc,slot_pc,call_pc);}
static unsigned eh_disable(EnvironmentHook*s);
static unsigned eh_account_disable(void*opaque){return eh_disable(opaque);}
static void eh_account_external(void*opaque,U pc,U target,U a,U b)
{(void)eh_invoke(opaque,pc,target,a,b,pc+4);}
static timer_accounting_services eh_services(EnvironmentHook*s)
{timer_accounting_services v={s,eh_account_read,eh_account_write,eh_account_ticks,eh_account_disable,eh_account_external};return v;}
static unsigned eh_disable(EnvironmentHook*s)
{
    U old=eh_action(s,MAPPER_MRS,0x9466c,UINT64_C(0xd53b4228));
    (void)eh_action(s,MAPPER_DAIFSET,0x94670,2);
    if(!(old&128)&&(eh_read(s,0x94684,0xb0380,1)&4)&&eh_read(s,0x94690,0x50ab18,8)){
        U now=eh_ticks(s,0x946a0,0xa50d8,0xa50dc),object=eh_read(s,0x946a8,0x50ab18,8);
        timer_accounting_services v=eh_services(s);environment_hook_accounting_start_internal(&v,object,now);
    }
    return !(old&128);
}
static void eh_restore(EnvironmentHook*s,unsigned enabled)
{
    if(!enabled)return;
    if((eh_read(s,0x946dc,0xb0380,1)&4)&&eh_read(s,0x946e8,0x50ab18,8)){
        U now=eh_ticks(s,0x946f8,0xa50d8,0xa50dc);timer_accounting_services v=eh_services(s);
        environment_hook_accounting_end_internal(&v,now);environment_hook_phase_internal(&v,0,0);
    }
    (void)eh_action(s,MAPPER_DAIFCLR,0x94708,2);
}
/* Real9C040(command0) queries the current record through the live registry.
 * Its output pointer is private caller stack scratch, represented by a C
 * local; registry reads, IRQ operations and dispatch-table read stay real. */
static U eh_current_query(EnvironmentHook*s)
{
    U current=eh_read(s,0x9c140,0xd9e28,8);
    U identifier=current==4?UINT32_MAX:eh_read(s,0x9c060,current+0x10,8);
    unsigned enabled=eh_disable(s);U spin=eh_read(s,0x968b8,0x50a5a0,4);
    if(!spin)eh_write(s,0x968d4,0x50a5a0,4,enabled+1);
    U count=eh_read(s,0x9bf4c,0x50ae18,4),record=0;
    if(count>identifier){U table=eh_read(s,0x9bf5c,0x50ae10,8);record=eh_read(s,0x9bf60,table+identifier*8,8);}
    U token=eh_read(s,0x968e0,0x50a5a0,4);eh_write(s,0x968ec,0x50a5a0,4,0);eh_restore(s,(uint32_t)(token-1));
    if(!record)eh_stop(s,4,0x9c068,0x9c09c,0);
    U branch=0x9c094+4*eh_read(s,0x9c084,0xb426d,1);
    if(branch!=0x9c0e8)eh_stop(s,4,0x9c090,branch,0);
    s->out->current_thread=record;return record;
}
int runtime_environment_hook_reference(const mapper_bus*bus,U entry,U lock,U ret,U daif,unsigned profile,
    service_table_invoke_fn invoke,void*opaque,environment_hook_result*out)
{
    if(!out)return 4;
    memset(out,0,sizeof(*out));out->daif=daif;
    EnvironmentHook state={.bus=bus,.out=out,.invoke=invoke,.opaque=opaque},*s=&state;
    if(setjmp(s->escape))return(int)out->status;
    if(!bus||profile!=ENVIRONMENT_HOOK_SERIALIZED_SINGLE_PE)eh_stop(s,4,entry,profile,0);
    if(entry==0x1e190){
        out->value=eh_take(s,lock);
        if(out->value==0x20002){U old=eh_read(s,0x1e1b8,lock+0x10,8);out->recursion=old+1;eh_write(s,0x1e1b8,lock+0x10,8,old+1);}
    }else if(entry==0x1e1c8){
        U current=eh_current_query(s),owner=eh_read(s,0x9c338,lock,8)&~UINT64_C(3);
        out->value=out->owner=owner;
        if(owner==current){
            U count=eh_read(s,0x1e210,lock+0x10,8);
            if(count){count=eh_read(s,0x1e220,lock+0x10,8);out->recursion=count-1;eh_write(s,0x1e220,lock+0x10,8,count-1);}
            else out->value=eh_drop(s,lock);
        }
    }else eh_stop(s,4,entry,entry,0);
    out->stop=ret;out->returned=1;return 0;
}
