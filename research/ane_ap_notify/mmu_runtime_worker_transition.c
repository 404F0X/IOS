#include "mmu_runtime_worker_transition.h"
#include <string.h>
#include <setjmp.h>

/* Reuse the checked priority/inheritance/ready-list algorithms. Public
 * entry names are private to this unit so the normal scheduler component
 * remains linkable alongside this transition component. */
#define runtime_scheduler_init transition_scheduler_init_internal
#define runtime_scheduler_priority transition_scheduler_priority_internal
#define runtime_scheduler_pool_reserve transition_scheduler_pool_internal
#define scheduler_retained_heap_prefix_internal transition_heap_internal
#include "mmu_runtime_scheduler_init.c"
#undef scheduler_retained_heap_prefix_internal
#undef runtime_scheduler_pool_reserve
#undef runtime_scheduler_priority
#undef runtime_scheduler_init
#include "mmu_runtime_timer.h"
#include "mmu_runtime_timer_accounting.h"
#include "mmu_runtime_worker_records.h"
#include "mmu_runtime_worker_boot_callback.h"

typedef mapper_word W;
typedef struct {
    const mapper_bus *original;mapper_bus bus;worker_transition_result *out;
    cache_control_invoke invoke;void *opaque;jmp_buf escape;
} Transition;
static void t_stop(Transition*t,unsigned status,W pc,W missing,W width)
{t->out->status=status;t->out->stop=pc;t->out->missing=missing;t->out->width=width;longjmp(t->escape,1);}
static int t_bus_read(void*opaque,W pc,W address,unsigned width,W*value)
{
    Transition*t=opaque;
    if(!t->original->read||!t->original->read(t->original->opaque,pc,address,width,value))return 0;
    t->out->reads++;return 1;
}
static int t_bus_physical(void*opaque,W pc,W address,unsigned width,W*value)
{
    Transition*t=opaque;
    if(!t->original->physical||!t->original->physical(t->original->opaque,pc,address,width,value))return 0;
    t->out->reads++;return 1;
}
static int t_bus_write(void*opaque,W pc,W address,unsigned width,W value)
{
    Transition*t=opaque;
    if(!t->original->write||!t->original->write(t->original->opaque,pc,address,width,value))return 0;
    t->out->writes++;return 1;
}
static int t_bus_action(void*opaque,unsigned kind,W pc,W operand,W*value)
{
    Transition*t=opaque;
    if(!t->original->action||!t->original->action(t->original->opaque,kind,pc,operand,value))return 0;
    t->out->actions++;
    if(kind==MAPPER_MRS&&(operand&~UINT64_C(31))==UINT64_C(0xd53b4220))t->out->daif=*value;
    if(kind==MAPPER_DAIFSET)t->out->daif|=operand<<6;
    if(kind==MAPPER_DAIFCLR)t->out->daif&=~(operand<<6);
    return 1;
}
static W t_read(Transition*t,W pc,W address,unsigned width)
{W value=0;if(!t_bus_read(t,pc,address,width,&value))t_stop(t,1,pc,address,width);return value;}
static void t_write(Transition*t,W pc,W address,unsigned width,W value)
{if(!t_bus_write(t,pc,address,width,value))t_stop(t,2,pc,address,width);}
static W t_call(Transition*t,W pc,W target,W a,W b,W c,W d,W mask,W return_pc)
{
    cache_control_call call={pc,target,{a,b,c,d},mask,return_pc};
    cache_control_callee result={0};t->out->calls++;t->out->pending=call;
    if(!t->invoke||!t->invoke(t->opaque,&call,&result)){
        if(result.status)t_stop(t,result.status,result.stop,result.missing,result.width);
        t_stop(t,4,target,target,0);
    }
    if(result.status||!result.returned)t_stop(t,result.status?result.status:4,
        result.stop?result.stop:target,result.missing,result.width);
    memset(&t->out->pending,0,sizeof(t->out->pending));return result.value;
}
/* Real mutex owner CAS, with an explicit serialized single-PE execution
 * profile. The CAS read is retained separately at its original PC. */
static W t_mutex_take(Transition*t,W object)
{
    W owner=t_read(t,0x9bae4,0xd9e28,8),old=t_read(t,0x9bae8,object,8),expected=old&3;
    W observed=t_read(t,0x9baf8,object,8);
    if(observed==expected){t_write(t,0x9baf8,object,8,owner|expected);return 0;}
    old=t_read(t,0x9bb08,object,8);
    return (old&~UINT64_C(3))==owner?0x20002:UINT32_C(0x80000006);
}
static void t_mutex_drop(Transition*t,W object)
{
    W old=t_read(t,0x9b964,object,8),owner=t_read(t,0x9b96c,0xd9e28,8),next=old&2;
    W observed=t_read(t,0x9b97c,object,8);
    if(observed!=(next|owner))t_stop(t,4,0x9b98c,0xa5954,0);
    t_write(t,0x9b97c,object,8,next);
}
static W t_action(Transition*t,unsigned kind,W pc,W operand)
{W value=0;if(!t_bus_action(t,kind,pc,operand,&value))t_stop(t,3,pc,operand,8);return value;}
static int t_timer_read(void*opaque,W pc,W address,unsigned width,W*value)
{*value=t_read(opaque,pc,address,width);return 1;}
static int t_timer_write(void*opaque,W pc,W address,unsigned width,W value)
{t_write(opaque,pc,address,width,value);return 1;}
static int t_timer_arch(void*opaque,W pc,unsigned reg,W*value)
{
    Transition*t=opaque;
    if(pc!=0x94644||reg!=TIMER_CNTPCT_EL0)t_stop(t,4,pc,reg,8);
    *value=t_action(t,MAPPER_MRS,pc,UINT64_C(0xd53be028));return 1;
}
static W t_ticks(Transition*t,W vptr_pc,W slot_pc,W call_pc)
{
    W vt=t_read(t,vptr_pc,0xd9d08,8),target=t_read(t,slot_pc,vt+0x18,8);
    if(target!=0x94644)t_stop(t,4,call_pc,target,0);
    timer_result r;int status=runtime_timer_reference(target,0xd9d08,0,0,0,call_pc+4,t->out->daif,
        t_timer_read,t_timer_write,t_timer_arch,t,&r);
    if(status)t_stop(t,status==TIMER_MISSING_ARCH?3:4,r.stop,r.missing,r.missing_size);
    return r.value;
}
static unsigned t_disable(Transition*t);
static W t_account_read(void*opaque,W pc,W address,unsigned width)
{return t_read(opaque,pc,address,width);}
static void t_account_write(void*opaque,W pc,W address,unsigned width,W value)
{t_write(opaque,pc,address,width,value);}
static W t_account_ticks(void*opaque,W vptr_pc,W slot_pc,W call_pc)
{return t_ticks(opaque,vptr_pc,slot_pc,call_pc);}
static unsigned t_account_disable(void*opaque){return t_disable(opaque);}
static void t_account_external(void*opaque,W pc,W target,W a,W b)
{(void)t_call(opaque,pc,target,a,b,0,0,3,pc+4);}
static timer_accounting_services t_services(Transition*t)
{timer_accounting_services s={t,t_account_read,t_account_write,t_account_ticks,t_account_disable,t_account_external};return s;}
static unsigned t_disable(Transition*t)
{
    W old=t_action(t,MAPPER_MRS,0x9466c,UINT64_C(0xd53b4228));
    (void)t_action(t,MAPPER_DAIFSET,0x94670,2);
    if(!(old&128)&&(t_read(t,0x94684,0xb0380,1)&4)&&t_read(t,0x94690,0x50ab18,8)){
        W now=t_ticks(t,0x946a0,0xa50d8,0xa50dc),object=t_read(t,0x946a8,0x50ab18,8);
        timer_accounting_services s=t_services(t);timer_accounting_start(&s,object,now);
    }
    return !(old&128);
}
static void t_restore(Transition*t,unsigned enable)
{
    if(!enable)return;
    if((t_read(t,0x946dc,0xb0380,1)&4)&&t_read(t,0x946e8,0x50ab18,8)){
        W now=t_ticks(t,0x946f8,0xa50d8,0xa50dc);timer_accounting_services s=t_services(t);
        timer_accounting_end(&s,now);timer_accounting_phase(&s,0,0);
    }
    (void)t_action(t,MAPPER_DAIFCLR,0x94708,2);
}
static W t_spin_take(Transition*t)
{
    unsigned enabled=t_disable(t);W old=t_read(t,0x968b8,0x50ac34,4);
    if(old)return 0x20002;
    t_write(t,0x968d4,0x50ac34,4,enabled+1);return 0;
}
static void t_spin_drop(Transition*t,W token)
{
    if(token)return;
    unsigned old=(uint32_t)t_read(t,0x968e0,0x50ac34,4);t_write(t,0x968ec,0x50ac34,4,0);
    t_restore(t,old-1u);
}
/* Actual request path, including the protected/deferred branch. A real SVC
 * is a strict architectural handoff, never a fabricated wait return. */
static void t_request(Transition*t)
{
    W initial=t_action(t,MAPPER_MRS,0x9b6d8,UINT64_C(0xd53b4237));
    unsigned enabled=t_disable(t);W token=t_spin_take(t),current=t_read(t,0x9b6ec,0xd9e28,8);
    if(current==4)goto leave;
    W el=t_action(t,MAPPER_MRS,0x94754,UINT64_C(0xd5384248));
    if(!(el&12))t_stop(t,4,0x94770,el,0);
    W spsel=t_action(t,MAPPER_MRS,0x94760,UINT64_C(0xd5384208));unsigned el1t=!(spsel&1);
    W protected=t_read(t,0x9b704,0x50ac29,1);
    if(el1t){
        current=t_read(t,0x9b710,0xd9e28,8);W state=t_read(t,0x9b71c,current+0x2a,1);
        if(((!(initial&128))|protected)!=1)t_stop(t,4,0x9b814,initial,0);
        if((((initial>>7)&1)|protected)==1&&state)t_stop(t,4,0x9b7e8,state,0);
    }
    if(protected&1){
        t_write(t,0x9b7c0,0x50ac2a,1,1);
        if(el1t){current=t_read(t,0x9b778,0xd9e28,8);if(t_read(t,0x9b77c,current+0x2a,1))t_stop(t,4,0x9b784,0xa57a8,0);}
    }else{
        t_write(t,0x9b750,0x50ac2a,1,0);t_spin_drop(t,token);
        t_write(t,0x9b75c,0x50ac28,1,1);
        if(el1t)t_stop(t,3,0x9b764,UINT64_C(0xd4000001),4);
        t_stop(t,4,0x9b768,0x9b660,0);
    }
leave:t_spin_drop(t,token);t_restore(t,enabled);
}
static void t_priority(Transition*t,W priority,W return_pc)
{
    (void)return_pc;W current=t_read(t,0x9c15c,0xd9e28,8);
    unsigned old=(unsigned)t_read(t,0x9bf98,current+0x29,1);
    if(old==(uint32_t)priority)return;
    W token=t_spin_take(t);
    scheduler_priority_result r={0};Priority p={.bus=&t->bus,.result=&r,.invoke=t->invoke,.opaque=t->opaque,.daif=t->out->daif};
    if(setjmp(p.escape))t_stop(t,r.core.status,r.core.stop,r.core.missing,r.core.width);
    unsigned previous=(unsigned)priority_read(&p,0x9bfb0,current+0x28,1);
    priority_write(&p,0x9bfb8,current+0x29,1,(uint32_t)priority);
    unsigned effective=priority_effective(&p,current);
    unsigned state=(unsigned)priority_read(&p,0x9bfc0,current+0x2a,1);
    if(!state){priority_remove(&p,current,previous);priority_insert(&p,current,effective);state=(unsigned)priority_read(&p,0x9bfe4,current+0x2a,1);}
    if(state==3)(void)t_call(t,0x9bff4,0x9b030,current,0,0,0,1,0x9bff8);
    t_spin_drop(t,token);t_request(t);
}
static W t_protected_enter(Transition*t)
{
    unsigned enabled=t_disable(t);W old=t_read(t,0x9c2f0,0x50ac29,1);
    if(!(old&1))t_write(t,0x9c2fc,0x50ac29,1,1);
    t_restore(t,enabled);return(uint32_t)old;
}
static void t_protected_leave(Transition*t,W old)
{
    if((uint32_t)old)return;
    t_write(t,0x9c320,0x50ac29,1,0);
    if(t_read(t,0x9c324,0x50ac2a,1))t_request(t);
}
static void t_observer(Transition*t,W next)
{
    W cursor=0xda278;
    for(;;){
        W object=t_read(t,0xa105c,cursor,8);if(!object)return;
        if(!t_read(t,0xa1064,object+4,4)){
            if(t_read(t,0xa110c,object+0x54,1)&2)return;
            (void)t_call(t,0xa111c,0xa107c,next,0,0,0,1,0xa1120);t_stop(t,4,0xa1120,0xa30a0,0);
        }
        cursor=object+0x60;
    }
}
static void t_post_transition(Transition*t,W receiver)
{
    W protection=t_protected_enter(t);unsigned enabled=t_disable(t);
    if(!t_read(t,0xa3f98,receiver+0x44,4))t_priority(t,0,0xa3fb0);
    t_restore(t,enabled);t_protected_leave(t,protection);
}
static void t_vector(Transition*t,W object,W index,W old,W next,W flag,W return_pc)
{
    W buffer=t_read(t,0xa3f50,object,8),target=t_read(t,0xa3f58,buffer+index*16,8);
    if(!target)return;
    t_write(t,0xa3f64,object+8,8,index);
    W receiver=t_read(t,0xa3f68,buffer+index*16+8,8);
    t->out->callbacks++;
    if(target==0x98530&&(uint32_t)next==0x21&&(uint32_t)old<=0x20&&
        ((UINT64_C(1)<<(old&63))&UINT64_C(0x10000001f)))return;
    if(target==0x9ec3c){
        t->out->calls++;t->out->pending=(cache_control_call){0xa3f78,target,
            {receiver,(uint32_t)old,(uint32_t)next,(uint32_t)flag},15,return_pc};
        worker_records_result r;int status=runtime_worker_records_reference(&t->bus,receiver,
            (uint32_t)old,(uint32_t)next,(uint32_t)flag,return_pc,t->out->daif,NULL,NULL,&r);
        t->out->daif=r.daif;
        if(status||!r.returned)t_stop(t,status?status:4,r.stop,r.missing,r.width);
        memset(&t->out->pending,0,sizeof(t->out->pending));return;
    }
    if(target==0x8830){
        W args[4]={receiver,(uint32_t)old,(uint32_t)next,(uint32_t)flag};
        worker_boot_callback_result r;
        int status=runtime_worker_boot_callback_reference(target,args,return_pc,&r);
        t->out->calls++;
        if(status||!r.returned)t_stop(t,status?status:4,r.stop,r.missing,r.width);
        return;
    }
    (void)t_call(t,0xa3f78,target,receiver,(uint32_t)old,(uint32_t)next,(uint32_t)flag,15,return_pc);
}
int runtime_worker_transition_reference(const mapper_bus*bus,W receiver,W old_state,W new_state,W notify,
    W return_pc,W daif,unsigned profile,cache_control_invoke invoke,void*opaque,worker_transition_result*out)
{
    memset(out,0,sizeof(*out));out->receiver=receiver;out->old_state=(uint32_t)old_state;
    out->new_state=(uint32_t)new_state;out->daif=daif;
    Transition state={.original=bus,.out=out,.invoke=invoke,.opaque=opaque},*t=&state;
    t->bus=(mapper_bus){t,t_bus_read,t_bus_physical,t_bus_write,t_bus_action};
    if(setjmp(t->escape))return(int)out->status;
    if(!bus||profile!=WORKER_TRANSITION_SERIALIZED_SINGLE_PE)t_stop(t,4,0xa3fc4,profile,0);
    unsigned old=(uint32_t)old_state,next=(uint32_t)new_state;
    if(old==next){out->returned=1;out->stop=return_pc;return 0;}
    t_priority(t,0x3f,0xa4008);
    /* A4010's status is intentionally unused by its original caller. */
    (void)t_mutex_take(t,receiver+8);
    W flags=t_read(t,0xa4014,receiver+0x6c,1);
    t_write(t,0xa401c,receiver+0x6c,4,flags|0x200);
    if(next==0x10){
        if(t_read(t,0xa4028,receiver,4)){out->value=1;goto finish;}
    }else t_write(t,0xa4040,receiver+0x6c,4,flags|0x201);
    W mode=t_read(t,0xa4044,receiver+0x58,4),chosen=mode==4&&next==0x10?8:next;
    t_write(t,0xa404c,receiver+0x18,4,next);
    if(next>old){
        for(W i=0;;i++){
            W count=t_read(t,0xa406c,receiver+0x38,8);if(i>=count)break;
            t_vector(t,receiver+0x20,i,old,chosen,0,0xa4084);
        }
    }else t_stop(t,4,0xa408c,0xa408c,0);
    t_write(t,0xa4108,receiver+0x28,8,UINT32_MAX);
    flags=t_read(t,0xa410c,receiver+0x6c,1);t_write(t,0xa4114,receiver+0x6c,4,flags|0x300);
    if(next>0x21)t_stop(t,4,0xa4264,next,0);
    if((UINT64_C(1)<<next)&UINT64_C(0x1013e))t_stop(t,4,0xa413c,0xa413c,0);
    if(!((UINT64_C(1)<<next)&UINT64_C(0x300000000)))t_stop(t,4,0xa4264,next,0);
    t_write(t,0xa421c,receiver+0x10,4,next);
finish:
    t_mutex_drop(t,receiver+8);
    if(!(out->value&1)&&(uint32_t)notify)
        t_observer(t,next);
    t_write(t,0xa4240,receiver+0x6c,4,0x100);
    t_post_transition(t,receiver);
    out->returned=1;out->stop=return_pc;return 0;
}
