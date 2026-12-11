/* Independent object/state algorithm for the T8132 ANE timer classes.
 * Addresses identify source instructions, not values to populate RAM with. */
#include "mmu_runtime_timer.h"
#include <setjmp.h>
#include <string.h>
#include "mmu_runtime_timer_accounting.c"
typedef timer_word U;
typedef struct {
    timer_read_fn read; timer_write_fn write; timer_arch_fn arch;
    void *opaque; timer_result *r; jmp_buf boundary;
} Timer;

static unsigned irq_disable(Timer *t);
static void irq_restore(Timer *t,unsigned enable);
static void active_accounting_start(Timer *t,U object,U timestamp);
static void active_accounting_end(Timer *t,U timestamp);

static void halt(Timer *t,unsigned status,U pc,U missing,U size)
{
    t->r->status=status;t->r->stop=pc;t->r->missing=missing;
    t->r->missing_size=size;longjmp(t->boundary,1);
}
static U get(Timer *t,U pc,U a,unsigned n)
{
    U v;
    if(!t->read(t->opaque,pc,a,n,&v))halt(t,TIMER_MISSING_READ,pc,a,n);
    if(n<8)v&=(UINT64_C(1)<<(n*8))-1;
    return v;
}
static void put(Timer *t,U pc,U a,unsigned n,U v)
{
    if(n<8)v&=(UINT64_C(1)<<(n*8))-1;
    if(!t->write(t->opaque,pc,a,n,v))halt(t,TIMER_MISSING_WRITE,pc,a,n);
}
static U reg(Timer *t,U pc,unsigned id)
{
    U v;
    if(!t->arch(t->opaque,pc,id,&v))halt(t,TIMER_MISSING_ARCH,pc,id,8);
    if(id==TIMER_CNTFRQ_EL0)++t->r->frequency_reads;
    else ++t->r->counter_reads;
    return v;
}
static void external(Timer *t,U pc,U target,U a,U b)
{
    t->r->external_arg0=a;t->r->external_arg1=b;
    halt(t,TIMER_EXTERNAL_CALL,pc,target,0);
}
static U ticks(Timer *t,U o)
{
    U v=reg(t,0x94644,TIMER_CNTPCT_EL0);
    U sign=get(t,0x94648,o+0x5c,1),delta=get(t,0x9464c,o+0x38,8);
    return v+(sign?0-delta:delta);
}
static U virtual_ticks(Timer *t,U o,U vptr_pc,U slot_pc,U call_pc)
{
    U vt=get(t,vptr_pc,o,8),fn=get(t,slot_pc,vt+0x18,8);
    if(fn!=0x94644)external(t,call_pc,fn,o,0);
    return ticks(t,o);
}
static unsigned irq_disable(Timer *t)
{
    U old=t->r->daif;t->r->daif|=0x80;
    if(!(old&0x80)){
        U flags=get(t,0x94684,0xb0380,1);
        if(flags&4){
            U accounting=get(t,0x94690,0x50ab18,8);
            if(accounting){
                U now=virtual_ticks(t,0xd9d08,0x946a0,0xa50d8,0xa50dc);
                accounting=get(t,0x946a8,0x50ab18,8);
                active_accounting_start(t,accounting,now);
            }
        }
    }
    return !(old&0x80);
}
static void irq_restore(Timer *t,unsigned enable)
{
    if(!enable)return;
    U flags=get(t,0x946dc,0xb0380,1);
    if(flags&4){
        U accounting=get(t,0x946e8,0x50ab18,8);
        if(accounting){
            U now=virtual_ticks(t,0xd9d08,0x946f8,0xa50d8,0xa50dc);
            active_accounting_end(t,now);
        }
    }
    t->r->daif&=~UINT64_C(0x80);
}
static U accounting_read(void *host,U pc,U address,unsigned width)
{
    return get(host,pc,address,width);
}
static void accounting_write(void *host,U pc,U address,unsigned width,U value)
{
    put(host,pc,address,width,value);
}
static U accounting_ticks(void *host,U vptr_pc,U slot_pc,U call_pc)
{
    return virtual_ticks(host,0xd9d08,vptr_pc,slot_pc,call_pc);
}
static unsigned accounting_disable_irq(void *host)
{
    return irq_disable(host);
}
static void accounting_external(void *host,U pc,U target,U a,U b)
{
    external(host,pc,target,a,b);
}
static timer_accounting_services accounting_services(Timer *t)
{
    timer_accounting_services s={t,accounting_read,accounting_write,
        accounting_ticks,accounting_disable_irq,accounting_external};
    return s;
}
static void active_accounting_start(Timer *t,U object,U timestamp)
{
    timer_accounting_services s=accounting_services(t);
    timer_accounting_start(&s,object,timestamp);
}
static void active_accounting_end(Timer *t,U timestamp)
{
    timer_accounting_services s=accounting_services(t);
    timer_accounting_end(&s,timestamp);
    timer_accounting_phase(&s,0,0); /* original94704, after a57ec returns */
}
static U adjust(Timer *t,U o,U requested)
{
    unsigned outer=irq_disable(t),inner=irq_disable(t);
    U vt=get(t,0x99ac0,o,8),offset=get(t,0x99ac8,o+0x38,8);
    U fn=get(t,0x99acc,vt+0x18,8),mode=get(t,0x99ad0,o+0x5d,1);
    put(t,0x99ad8,o+0x38,8,0);put(t,0x99adc,o+0x5d,1,0);
    if(fn!=0x94644)external(t,0x99ae0,fn,o,0);
    U raw=ticks(t,o);
    put(t,0x99aec,o+0x38,8,offset);put(t,0x99af0,o+0x5d,1,mode);
    irq_restore(t,inner);
    U now=virtual_ticks(t,o,0xa5518,0xa50d8,0xa50dc);
    mode=get(t,0x99b00,o+0x5d,1);
    if(mode && now>requested){
        put(t,0x99b10,o+0x48,8,now);put(t,0x99b10,o+0x50,8,raw);
        put(t,0x99b14,o+0x38,8,now-requested);
    }else{
        unsigned enabled=irq_disable(t),negative=raw>requested;
        U delta=negative?raw-requested:requested-raw;
        put(t,0x99b30,o+0x5c,1,negative);put(t,0x99b34,o+0x38,8,delta);
        irq_restore(t,enabled);
    }
    irq_restore(t,outer);return 0;
}
static void multiplier(Timer *t,U o,uint32_t hz,U pc)
{
    put(t,pc,o+0x58,4,hz%1000000u?0:hz/1000000u);
}
static void initialize(Timer *t,U o)
{
    U flags=get(t,0x96bb4,o+0x18,1);
    if(!(flags&1)){
        U base=get(t,0x96bc0,o+8,8);
        if(base){
            U length=get(t,0x96bc8,o+0x10,8);
            external(t,0x96bd4,0x9cd18,base,length?length:1);
        }
    }
    put(t,0x96bec,o+0x18,1,flags|1);
    U value=get(t,0x99990,o+0x28,4);
    if(!value && !get(t,0x99998,o+0x24,4))put(t,0x999a4,o+0x28,4,4);
    uint32_t hz=(uint32_t)get(t,0x999a8,o+0x20,4);
    U length=get(t,0x999cc,0xda9f3,4);
    multiplier(t,o,hz,0x999dc);
    if(length!=8)halt(t,TIMER_UNSUPPORTED,0x936d0,length,0);
    U offset=get(t,0x937f8,0xda9f7,8);
    put(t,0x999ec,o+0x38,8,offset);
    put(t,0x99a30,o+0x48,8,0);put(t,0x99a30,o+0x50,8,0);
    put(t,0x99a34,o+0x5d,1,0);
}
static U dispatch(Timer *t,U o,uint32_t command,U a,U b,int native)
{
    if(native && command==1)put(t,0x9463c,o+0x20,4,reg(t,0x94638,TIMER_CNTFRQ_EL0));
    switch(command){
    case 1:initialize(t,o);return 0;
    case 2:return 0;
    case 3:
        put(t,0x99a2c,o+0x38,8,0);
        put(t,0x99a30,o+0x48,8,0);put(t,0x99a30,o+0x50,8,0);
        put(t,0x99a34,o+0x5d,1,0);return 0;
    case 4:{
        U value=virtual_ticks(t,o,0x99a3c,0xa50d8,0xa50dc);
        put(t,0x99a50,o+0x40,8,value);return 0;
    }
    case 5:{
        U vt=get(t,0x99a58,o,8),requested=get(t,0x99a5c,o+0x40,8);
        U fn=get(t,0x99a64,vt+0x28,8);
        if(fn!=0x99a9c)external(t,0x99a68,fn,o,requested);
        return adjust(t,o,requested);
    }
    case 8:{
        U vt=get(t,0xa5260,o,8),fn=get(t,0xa5268,vt+a*8,8);
        put(t,0xa526c,b,8,fn);return 0;
    }
    case 0x3d:
        put(t,0x99a84,o+0x20,4,a);multiplier(t,o,(uint32_t)a,0x99a90);return 0;
    case 0x3e:
        put(t,0x99a0c,o+0x5d,1,a!=0);
        if(!a){put(t,0x99a18,o+0x48,8,0);put(t,0x99a18,o+0x50,8,0);}
        return 0;
    default:return UINT64_C(0x80000003);
    }
}
static U convert(Timer *t,U o,U value,int to_ticks)
{
    U multiple=get(t,to_ticks?0x99b70:0x99b4c,o+0x58,4);
    if(multiple)return to_ticks?value*multiple:value/multiple;
    U hz=get(t,to_ticks?0x99b80:0x99b60,o+0x20,4);
    if(to_ticks)return (value*hz)/1000000u;
    return hz?(value*1000000u)/hz:0; /* A64 UDIV divisor zero -> zero. */
}
int runtime_timer_reference(U entry,U x0,U x1,U x2,U x3,U caller_return,U daif,
                             timer_read_fn read,timer_write_fn write,
                             timer_arch_fn architecture,void *opaque,
                             timer_result *result)
{
    if(!result)return TIMER_INVALID_ARGUMENT;
    memset(result,0,sizeof(*result));result->stop=entry;result->daif=daif;
    if(!read||!write||!architecture){result->status=TIMER_INVALID_ARGUMENT;return (int)result->status;}
    Timer t;
    memset(&t,0,sizeof(t));t.read=read;t.write=write;t.arch=architecture;
    t.opaque=opaque;t.r=result;
    if(setjmp(t.boundary))return (int)result->status;
    switch(entry){
    case 0x96b84:external(&t,0x96ba4,0x9f270,0xcd8d5,x1);break;
    case 0x94630:case 0x99950:
        result->value=dispatch(&t,x0,(uint32_t)x1,x2,x3,entry==0x94630);break;
    case 0x94644:result->value=ticks(&t,x0);break;
    case 0x99a9c:result->value=adjust(&t,x0,x1);break;
    case 0x99b4c:case 0x99b70:
        result->value=convert(&t,x0,x1,entry==0x99b70);break;
    default:halt(&t,TIMER_UNSUPPORTED,entry,entry,0);
    }
    result->stop=caller_return;return TIMER_RETURNED;
}
