/* A3988 startup and A3AFC's actual72-byte service/work table.
 * Reuse allocator/realloc/memset code, never saved allocator return values. */
#include "mmu_runtime_service_table.h"
#include "mmu_runtime_timer.h"
#include "mmu_runtime_timer_accounting.h"
#define runtime_callback_vector_register service_table_unused_vector_register
#define runtime_callback_vector_reserve service_table_unused_vector_reserve
#define callback_vector_heap_reference_internal service_table_heap_internal
#include "mmu_runtime_callback_vector.c"
#undef callback_vector_heap_reference_internal
#undef runtime_callback_vector_register
#undef runtime_callback_vector_reserve

typedef struct {
    CallbackVector cv;service_table_result *out;
    service_table_invoke_fn invoke;void *invoke_opaque;
} ServiceTable;

static void st_stop(ServiceTable*s,unsigned status,U pc,U missing,U width)
{
    s->out->status=status;s->out->stop=pc;s->out->missing=missing;
    s->out->width=width;longjmp(s->cv.escape,1);
}
static U st_read(ServiceTable*s,U pc,U address,unsigned width)
{return cv_read(&s->cv,pc,address,width);}
static void st_write(ServiceTable*s,U pc,U address,unsigned width,U value)
{cv_write(&s->cv,pc,address,width,value);}
static U st_action(ServiceTable*s,unsigned kind,U pc,U operand)
{
    U value=0;
    if(!s->cv.bus->action||!s->cv.bus->action(s->cv.bus->opaque,kind,pc,operand,&value))
        st_stop(s,3,pc,operand,0);
    if(kind==MAPPER_DAIFSET)s->out->daif|=operand<<6;
    if(kind==MAPPER_DAIFCLR)s->out->daif&=~(operand<<6);
    return value;
}
static int st_dispatch_read(void*opaque,U pc,U address,unsigned width,U*value)
{
    ServiceTable*s=opaque;
    return s->cv.bus->read&&s->cv.bus->read(s->cv.bus->opaque,pc,address,width,value);
}
static int st_dispatch_write(void*opaque,U pc,U address,unsigned width,U value)
{
    ServiceTable*s=opaque;
    return s->cv.bus->write&&s->cv.bus->write(s->cv.bus->opaque,pc,address,width,value);
}
static U st_invoke(ServiceTable*s,U pc,U target,const U arguments[8],U mask,U ret);
static int st_dispatch_invoke(void*opaque,U pc,U target,const U arguments[4],U*value)
{
    U args[8]={arguments[0],arguments[1],arguments[2],arguments[3]};
    *value=st_invoke(opaque,pc,target,args,3,pc+4);return 1;
}
static U st_invoke(ServiceTable*s,U pc,U target,const U arguments[8],U mask,U ret)
{
    service_table_call*c=&s->out->pending;memset(c,0,sizeof(*c));
    c->pc=pc;c->target=target;c->defined_argument_mask=mask;c->return_pc=ret;
    memcpy(c->arguments,arguments,sizeof(c->arguments));s->out->invokes++;
    if(target==0x99d70){
        U registers[31]={0};memcpy(registers,arguments,4*sizeof(U));registers[30]=ret;
        int status=runtime_device_dispatch_reference(registers,st_dispatch_read,
            st_dispatch_write,st_dispatch_invoke,s,&s->out->device);
        if(status)st_stop(s,status,s->out->device.stop,s->out->device.missing,
            s->out->device.missing_size);
        return s->out->device.value;
    }
    service_table_callee_result r={.stop=target,.daif=s->out->daif,.status=4};
    if(!s->invoke||!s->invoke(s->invoke_opaque,c,&r)||!r.returned){
        s->out->daif=r.daif;st_stop(s,r.status?r.status:4,r.stop,r.missing,r.width);
    }
    s->out->daif=r.daif;return r.value;
}
static int st_timer_read(void*opaque,U pc,U address,unsigned width,U*value)
{ServiceTable*s=opaque;*value=st_read(s,pc,address,width);return 1;}
static int st_timer_write(void*opaque,U pc,U address,unsigned width,U value)
{st_write(opaque,pc,address,width,value);return 1;}
static int st_timer_arch(void*opaque,U pc,unsigned reg,U*value)
{
    ServiceTable*s=opaque;U word;
    if(reg==TIMER_CNTPCT_EL0&&pc==0x94644)word=UINT64_C(0xd53be028);
    else if(reg==TIMER_CNTFRQ_EL0&&pc==0x94638)word=UINT64_C(0xd53be008);
    else {st_stop(s,4,pc,reg,0);return 0;}
    *value=st_action(s,MAPPER_MRS,pc,word);return 1;
}
static U st_ticks(ServiceTable*s,U vptr_pc,U slot_pc,U call_pc)
{
    U object=0xd9d08,vt=st_read(s,vptr_pc,object,8),target=st_read(s,slot_pc,vt+24,8);
    if(target!=0x94644){U a[8]={object};return st_invoke(s,call_pc,target,a,1,call_pc+4);}
    timer_result r;int status=runtime_timer_reference(target,object,0,0,0,call_pc+4,s->out->daif,
        st_timer_read,st_timer_write,st_timer_arch,s,&r);
    s->out->daif=r.daif;
    if(status)st_stop(s,status==TIMER_MISSING_ARCH?3:4,r.stop,r.missing,r.missing_size);
    return r.value;
}
static U st_accounting_read(void*o,U pc,U address,unsigned width)
{return st_read(o,pc,address,width);}
static void st_accounting_write(void*o,U pc,U address,unsigned width,U value)
{st_write(o,pc,address,width,value);}
static U st_accounting_ticks(void*o,U vptr,U slot,U call)
{return st_ticks(o,vptr,slot,call);}
static unsigned st_disable_irq(ServiceTable*s);
static unsigned st_accounting_disable(void*o){return st_disable_irq(o);}
static void st_accounting_external(void*o,U pc,U target,U a,U b)
{U arguments[8]={a,b};(void)st_invoke(o,pc,target,arguments,3,pc+4);}
static timer_accounting_services st_accounting(ServiceTable*s)
{
    timer_accounting_services services={s,st_accounting_read,st_accounting_write,
        st_accounting_ticks,st_accounting_disable,st_accounting_external};return services;
}
static unsigned st_disable_irq(ServiceTable*s)
{
    U old=st_action(s,MAPPER_MRS,0x9466c,UINT64_C(0xd53b4228));
    s->out->daif=old;st_action(s,MAPPER_DAIFSET,0x94670,2);
    if(!(old&128)&&(st_read(s,0x94684,0xb0380,1)&4)){
        if(st_read(s,0x94690,0x50ab18,8)){
            U timestamp=st_ticks(s,0x946a0,0xa50d8,0xa50dc);
            U object=st_read(s,0x946a8,0x50ab18,8);
            timer_accounting_services services=st_accounting(s);
            timer_accounting_start(&services,object,timestamp);
        }
    }
    return !(old&128);
}
static void st_restore_irq(ServiceTable*s,unsigned enable)
{
    if(!enable)return;
    if(st_read(s,0x946dc,0xb0380,1)&4){
        if(st_read(s,0x946e8,0x50ab18,8)){
            U timestamp=st_ticks(s,0x946f8,0xa50d8,0xa50dc);
            timer_accounting_services services=st_accounting(s);
            timer_accounting_end(&services,timestamp);
            timer_accounting_phase(&services,0,0);
        }
    }
    st_action(s,MAPPER_DAIFCLR,0x94708,2);
}
static U st_enter(ServiceTable*s)
{
    unsigned enable=st_disable_irq(s);U old=st_read(s,0x9c2f0,0x50ac29,1);
    if(!(old&1))st_write(s,0x9c2fc,0x50ac29,1,1);
    st_restore_irq(s,enable);return (uint32_t)old;
}
static void st_leave(ServiceTable*s,U old)
{
    if((uint32_t)old)return;
    st_write(s,0x9c320,0x50ac29,1,0);
    if(st_read(s,0x9c324,0x50ac2a,1)){
        U arguments[8]={0};(void)st_invoke(s,0x9c32c,0x9b6c0,arguments,0,0);
    }
}
static U st_grow(ServiceTable*s,uint32_t requested)
{
    uint32_t capacity=(uint32_t)st_read(s,0xa3b14,0xda218,4);
    s->out->old_capacity=capacity;s->out->new_capacity=capacity;
    if(capacity>=requested)return 0;
    U protection=st_enter(s),size=(U)requested*72;
    U original=st_read(s,0xa3b4c,0xda220,8);
    capacity=(uint32_t)st_read(s,0xa3b50,0xda218,4);
    st_write(s,0xa3b58,0xda218,4,requested);s->out->new_capacity=requested;
    U table=cv_realloc(&s->cv,original,size);
    st_write(s,0xa3b60,0xda220,8,table);s->out->table=table;
    U status=UINT64_C(0x80000005);
    if(table){
        cv_zero(&s->cv,table,size);
        U i=capacity,p=table+(U)capacity*72;
        for(;;){
            uint32_t count=(uint32_t)st_read(s,0xa3b84,0xda218,4);
            if(i>=count)break;
            st_write(s,0xa3b94,p,4,1);st_write(s,0xa3b98,p+4,4,1);
            st_write(s,0xa3b9c,p+0x38,4,(uint32_t)i);
            /* MOV W11,#-1 zero-extends before STR X11. */
            st_write(s,0xa3ba0,p+0x10,8,UINT32_MAX);i++;p+=72;
        }
        status=0;
    }
    st_leave(s,protection);return status;
}
static U st_startup(ServiceTable*s,uint32_t argument)
{
    U arguments[8]={0};
    if(argument)(void)st_invoke(s,0xa399c,0xa4430,arguments,1,0xa39a0);
    st_write(s,0xa39ac,0xda1ec,4,0x21);
    U object=st_read(s,0x9684,0xd8890,8),vptr=st_read(s,0x9688,object,8);
    U target=st_read(s,0x968c,vptr,8);
    arguments[0]=object;arguments[1]=20;
    (void)st_invoke(s,0x9690,target,arguments,15,0xa39b4);
    U protection=st_enter(s);
    if(!st_grow(s,1)){
        U factory[8]={0xcda94,0xa3d18,0xda1d8,0,0x800,0x3e,0,0};
        U worker=st_invoke(s,0xa39ec,0x9b200,factory,63,0xa39f0);
        st_write(s,0xa39f4,0x50ab00,8,worker);s->out->worker=worker;
        if(worker){
            U priority[8]={worker,63};(void)st_invoke(s,0xa3a00,0x9c150,priority,3,0xa3a04);
            worker=st_read(s,0xa3a04,0x50ab00,8);
            U mode[8]={worker,9,2};(void)st_invoke(s,0xa3a10,0x9bc20,mode,7,0xa3a14);
        }
    }
    st_leave(s,protection);
    /* 9C310's void return preserves the original W19 token on the no-op
     * path, not a fabricated success result for a nonzero growth error. */
    return protection;
}
int runtime_service_table_reference(const mapper_bus*bus,U entry,U argument,U ret,U daif,
    service_table_invoke_fn invoke,void*opaque,service_table_result*out)
{
    if(!out)return 4;
    memset(out,0,sizeof(*out));out->stop=entry;out->daif=daif;
    if(!bus||!bus->read||!bus->write||(daif&~UINT64_C(0x3c0))){out->status=4;return 4;}
    ServiceTable*s=calloc(1,sizeof(*s));if(!s){out->status=4;return 4;}
    s->out=out;s->invoke=invoke;s->invoke_opaque=opaque;s->cv.bus=bus;s->cv.out=&out->allocator;
    s->cv.heap.read=cv_heap_read;s->cv.heap.write=cv_heap_write;s->cv.heap.backed=cv_backed;
    s->cv.heap.out=&out->allocator.heap;CallbackVector*previous=cv_active;cv_active=&s->cv;
    if(!setjmp(s->cv.escape)){
        int error=setjmp(s->cv.heap.escape);
        if(error)st_stop(s,error==100?1:error==101?2:4,out->allocator.heap.stop,
            out->allocator.heap.missing,out->allocator.heap.missing_size);
        if(entry==0xa3988)out->value=st_startup(s,(uint32_t)argument);
        else if(entry==0xa3afc)out->value=st_grow(s,(uint32_t)argument);
        else st_stop(s,4,entry,0,0);
        out->stop=ret;out->returned=1;
    }else if(!out->status){
        out->status=out->allocator.status;out->stop=out->allocator.stop;
        out->missing=out->allocator.missing;out->width=out->allocator.width;
    }
    cv_active=previous;free(s);return (int)out->status;
}
