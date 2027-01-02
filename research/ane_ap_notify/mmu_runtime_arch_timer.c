/* Independent94358 command1 algorithm. No architectural counter frequency,
 * interrupt-object state or hardware completion value is synthesized. */
#include "mmu_runtime_arch_timer.h"
#include <setjmp.h>
#include <string.h>
typedef timer_word ATWord;
typedef struct {
    timer_read_fn read;timer_write_fn write;timer_arch_fn architecture;
    arch_timer_action_fn action;arch_timer_invoke_fn invoke;
    void *opaque;arch_timer_result *out;jmp_buf stop;
} ArchTimer;

static void at_halt(ArchTimer *t,unsigned status,ATWord pc,ATWord missing,ATWord width)
{
    t->out->status=status;t->out->stop=pc;t->out->missing=missing;
    t->out->width=width;longjmp(t->stop,1);
}
static ATWord at_read(ArchTimer *t,ATWord pc,ATWord address,unsigned width)
{
    ATWord value;
    if(!t->read(t->opaque,pc,address,width,&value))at_halt(t,ARCH_TIMER_MISSING_READ,pc,address,width);
    ++t->out->reads;
    return width==4?(uint32_t)value:value;
}
static void at_write32(ArchTimer *t,ATWord pc,ATWord address,ATWord value)
{
    if(!t->write(t->opaque,pc,address,4,(uint32_t)value))at_halt(t,ARCH_TIMER_MISSING_WRITE,pc,address,4);
    ++t->out->writes;
}
static void at_action(ArchTimer *t,ATWord pc,unsigned kind)
{
    if(!t->action||!t->action(t->opaque,pc,kind,0))
        at_halt(t,ARCH_TIMER_MISSING_ACTION,pc,kind,kind==ARCH_TIMER_WRITE_CNTP_CTL?8:0);
    ++t->out->actions;
}
static ATWord at_call(ArchTimer *t,ATWord pc,ATWord target,ATWord a0,ATWord a1,
                       ATWord a2,ATWord a3,ATWord mask,ATWord return_pc)
{
    arch_timer_result *out=t->out;
    out->call=(arch_timer_call){pc,target,{a0,a1,a2,a3},mask,return_pc};
    memset(&out->callee,0,sizeof(out->callee));++out->calls;
    if(!t->invoke||!t->invoke(t->opaque,&out->call,&out->callee)||
       !out->callee.returned||out->callee.status){
        at_halt(t,ARCH_TIMER_PENDING_CALLEE,out->callee.stop?out->callee.stop:target,
                out->callee.missing,out->callee.width);
    }
    return out->callee.value;
}
static void at_set_frequency(ArchTimer *t,ATWord object,ATWord hz)
{
    uint32_t frequency=(uint32_t)hz,ratio=frequency/1000000u;
    at_write32(t,0x9445c,object+0x2c,frequency);
    if(frequency%1000000u)at_write32(t,0x94480,object+0x30,0);
    else at_write32(t,0x9446c,object+0x30,ratio);
}
static void at_initialize(ArchTimer *t,const ATWord registers[31])
{
    ATWord object=registers[0],frequency;
    if((uint32_t)registers[1]!=1)at_halt(t,ARCH_TIMER_UNSUPPORTED,0x94358,registers[1],0);
    if(!t->architecture||!t->architecture(t->opaque,0x94394,TIMER_CNTFRQ_EL0,&frequency))
        at_halt(t,ARCH_TIMER_MISSING_ARCH,0x94394,TIMER_CNTFRQ_EL0,8);
    ++t->out->frequency_reads;
    ATWord vt=at_read(t,0xa58c8,object,8),method=at_read(t,0xa58d4,vt,8);
    if(method==0x94358)at_set_frequency(t,object,frequency);
    else{
        ATWord value=at_call(t,0x943a0,method,object,0x3d,frequency,0,0xf,0x943a4);
        if((uint32_t)value){t->out->value=value;goto returned;}
    }
    at_action(t,0x943ac,ARCH_TIMER_WRITE_CNTP_CTL);
    at_action(t,0x943b0,ARCH_TIMER_DSB_SY);
    const ATWord controller=0xd9f70;
    vt=at_read(t,0x943b8,controller,8);
    uint32_t auxiliary=(uint32_t)at_read(t,0x943bc,object+0x20,4);
    uint32_t main_irq=(uint32_t)at_read(t,0x943bc,object+0x24,4);
    method=at_read(t,0x943c4,vt+0x38,8);
    if(auxiliary){
        (void)at_call(t,0x943e0,method,controller,main_irq,0x945d8,object,0xf,0x943e4);
        vt=at_read(t,0x943e4,controller,8);
        main_irq=(uint32_t)at_read(t,0x943e8,object+0x24,4);
        method=at_read(t,0x943f0,vt+0x48,8);
        (void)at_call(t,0x943f8,method,controller,main_irq,0x200,0,7,0x943fc);
        vt=at_read(t,0x943fc,controller,8);
        main_irq=(uint32_t)at_read(t,0x94400,object+0x24,4);
        method=at_read(t,0x94408,vt+0x28,8);
        (void)at_call(t,0x94410,method,controller,main_irq,1,0,7,0x94414);
        vt=at_read(t,0x94414,controller,8);
        auxiliary=(uint32_t)at_read(t,0x94418,object+0x20,4);
        method=at_read(t,0x94420,vt+0x38,8);
        (void)at_call(t,0x94430,method,controller,auxiliary,0x94600,object,0xf,0x94434);
        vt=at_read(t,0x94434,controller,8);
        main_irq=(uint32_t)at_read(t,0x94438,object+0x20,4);
    }else{
        (void)at_call(t,0x94498,method,controller,main_irq,0x94600,object,0xf,0x9449c);
        vt=at_read(t,0x9449c,controller,8);
        main_irq=(uint32_t)at_read(t,0x944a0,object+0x24,4);
    }
    method=at_read(t,0x944a4,vt+0x28,8);
    (void)at_call(t,0x944b0,method,controller,main_irq,1,0,7,0x944b4);
    t->out->value=0;
returned:
    t->out->returned=1;t->out->stop=registers[30];
}
int runtime_arch_timer_reference(const ATWord registers[31],
                                  timer_read_fn read,timer_write_fn write,
                                  timer_arch_fn architecture,
                                  arch_timer_action_fn action,
                                  arch_timer_invoke_fn invoke,void *opaque,
                                  arch_timer_result *result)
{
    if(!result)return ARCH_TIMER_INVALID_ARGUMENT;
    memset(result,0,sizeof(*result));result->stop=0x94358;
    if(!registers||!read||!write){result->status=ARCH_TIMER_INVALID_ARGUMENT;return (int)result->status;}
    ArchTimer t;
    memset(&t,0,sizeof(t));t.read=read;t.write=write;t.architecture=architecture;
    t.action=action;t.invoke=invoke;t.opaque=opaque;t.out=result;
    if(!setjmp(t.stop))at_initialize(&t,registers);
    return (int)result->status;
}
