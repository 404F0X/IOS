/* Independent algorithm of T8132 ANE 99b98..99d70 and its clock wrappers. */
#include "mmu_runtime_clock_mux.h"
#include "mmu_runtime_timer_accounting.h"
#include <setjmp.h>
#include <string.h>

typedef timer_word CMWord;
typedef struct {
    timer_read_fn read;timer_write_fn write;timer_arch_fn architecture;
    arch_timer_invoke_fn invoke;void *opaque;clock_mux_result *out;jmp_buf stop;
} ClockMux;

static void cm_stop(ClockMux *c,unsigned status,CMWord pc,CMWord missing,CMWord width)
{
    c->out->status=status;c->out->stop=pc;c->out->missing=missing;
    c->out->width=width;longjmp(c->stop,1);
}
static CMWord cm_read(ClockMux *c,CMWord pc,CMWord address,unsigned width)
{
    CMWord value;
    if(!c->read(c->opaque,pc,address,width,&value))cm_stop(c,ARCH_TIMER_MISSING_READ,pc,address,width);
    ++c->out->reads;
    if(width<8)value&=(UINT64_C(1)<<(8*width))-1;
    return value;
}
static void cm_write_width(ClockMux *c,CMWord pc,CMWord address,unsigned width,CMWord value)
{
    if(width<8)value&=(UINT64_C(1)<<(8*width))-1;
    if(!c->write(c->opaque,pc,address,width,value))cm_stop(c,ARCH_TIMER_MISSING_WRITE,pc,address,width);
    ++c->out->writes;
}
static void cm_write(ClockMux *c,CMWord pc,CMWord address,CMWord value)
{
    cm_write_width(c,pc,address,8,value);
}
static CMWord cm_call(ClockMux *c,CMWord pc,CMWord target,CMWord a0,CMWord a1,
                       CMWord a2,CMWord a3,CMWord mask,CMWord return_pc)
{
    clock_mux_result *out=c->out;
    out->call=(arch_timer_call){pc,target,{a0,a1,a2,a3},mask,return_pc};
    memset(&out->callee,0,sizeof(out->callee));++out->calls;
    if(target==0x94630||target==0x99950||target==0x94644||target==0x99a9c||
       target==0x99b4c||target==0x99b70||target==0x96b84){
        timer_result timer;
        runtime_timer_reference(target,a0,a1,a2,a3,return_pc,out->daif,
            c->read,c->write,c->architecture,c->opaque,&timer);
        out->daif=timer.daif;
        out->callee=(arch_timer_callee_result){timer.value,timer.stop,
            timer.missing,timer.missing_size,timer.status,timer.status==TIMER_RETURNED};
    }else if(c->invoke){
        if(!c->invoke(c->opaque,&out->call,&out->callee))out->callee.returned=0;
    }
    if(!out->callee.returned||out->callee.status)
        cm_stop(c,ARCH_TIMER_PENDING_CALLEE,out->callee.stop?out->callee.stop:target,
                out->callee.missing,out->callee.width);
    return out->callee.value;
}
static CMWord cm_init(ClockMux *c,CMWord object,CMWord return_pc)
{
    CMWord vt=cm_read(c,0xa512c,object,8),fn=cm_read(c,0xa5138,vt,8);
    return cm_call(c,0xa5140,fn,object,1,0,0,15,return_pc);
}
static CMWord cm_command(ClockMux *c,CMWord object,CMWord command,CMWord arg,
                          CMWord pc,CMWord return_pc,int enable)
{
    CMWord vt=cm_read(c,enable?0xa53e8:0xa53d4,object,8);
    CMWord fn=cm_read(c,enable?0xa53f4:0xa53e0,vt,8);
    return cm_call(c,pc,fn,object,command,arg,0,15,return_pc);
}
static CMWord cm_time(ClockMux *c,CMWord object,CMWord return_pc)
{
    CMWord vt=cm_read(c,0x9e0d8,object,8),fn=cm_read(c,0xa50d8,vt+0x18,8);
    CMWord ticks=cm_call(c,0xa50dc,fn,object,0,0,0,1,0x9e0e4);
    vt=cm_read(c,0xa568c,object,8);fn=cm_read(c,0x9e0e8,vt+0x30,8);
    return cm_call(c,0xa5238,fn,object,ticks,0,0,3,return_pc);
}
static CMWord cm_set_time(ClockMux *c,CMWord object,CMWord timestamp,CMWord return_pc)
{
    if(timestamp>>63)return object; /* actual9e0f4 returns without mutation */
    CMWord vt=cm_read(c,0x9e104,object,8),fn=cm_read(c,0xa589c,vt+0x38,8);
    CMWord ticks=cm_call(c,0xa58a0,fn,object,timestamp,0,0,3,0x9e110);
    vt=cm_read(c,0xa568c,object,8);fn=cm_read(c,0x9e114,vt+0x28,8);
    return cm_call(c,0xa5238,fn,object,ticks,0,0,3,return_pc);
}
static CMWord cm_arm_at(ClockMux *c,CMWord object,CMWord timestamp,CMWord return_pc)
{
    CMWord now=cm_time(c,0xd9d08,0x9e084),delta=timestamp-now;
    if((int64_t)delta<=0)delta=0;
    CMWord vt=cm_read(c,0x9e0a4,object,8),fn=cm_read(c,0x9e0b0,vt+0x40,8);
    CMWord ticks=cm_call(c,0x9e0b8,fn,object,delta,0,0,3,0x9e0bc);
    vt=cm_read(c,0xa568c,object,8);fn=cm_read(c,0x9e0c0,vt+0x20,8);
    return cm_call(c,0xa5238,fn,object,ticks,0,0,3,return_pc);
}
static unsigned cm_irq_disable(ClockMux *c);
static CMWord cm_accounting_read(void *host,CMWord pc,CMWord a,unsigned n)
{
    return cm_read(host,pc,a,n);
}
static void cm_accounting_write(void *host,CMWord pc,CMWord a,unsigned n,CMWord v)
{
    cm_write_width(host,pc,a,n,v);
}
static CMWord cm_accounting_ticks(void *host,CMWord vptr_pc,CMWord slot_pc,CMWord call_pc)
{
    ClockMux *c=host;
    CMWord vt=cm_read(c,vptr_pc,0xd9d08,8),fn=cm_read(c,slot_pc,vt+0x18,8);
    return cm_call(c,call_pc,fn,0xd9d08,0,0,0,1,call_pc+4);
}
static unsigned cm_accounting_disable(void *host)
{
    return cm_irq_disable(host);
}
static void cm_accounting_external(void *host,CMWord pc,CMWord target,CMWord a,CMWord b)
{
    ClockMux *c=host;
    c->out->call=(arch_timer_call){pc,target,{a,b,0,0},3,pc+4};
    c->out->callee=(arch_timer_callee_result){0,pc,target,0,TIMER_EXTERNAL_CALL,0};
    cm_stop(c,ARCH_TIMER_PENDING_CALLEE,pc,target,0);
}
static timer_accounting_services cm_accounting(ClockMux *c)
{
    timer_accounting_services s={c,cm_accounting_read,cm_accounting_write,
        cm_accounting_ticks,cm_accounting_disable,cm_accounting_external};
    return s;
}
static unsigned cm_irq_disable(ClockMux *c)
{
    unsigned enabled=!(c->out->daif&0x80);
    c->out->daif|=0x80;
    if(enabled&&(cm_read(c,0x94684,0xb0380,1)&4)){
        CMWord object=cm_read(c,0x94690,0x50ab18,8);
        if(object){
            CMWord now=cm_accounting_ticks(c,0x946a0,0xa50d8,0xa50dc);
            object=cm_read(c,0x946a8,0x50ab18,8);
            timer_accounting_services s=cm_accounting(c);
            timer_accounting_start(&s,object,now);
        }
    }
    return enabled;
}
static void cm_irq_restore(ClockMux *c,uint32_t enabled)
{
    if(!enabled)return;
    if(cm_read(c,0x946dc,0xb0380,1)&4){
        CMWord object=cm_read(c,0x946e8,0x50ab18,8);
        if(object){
            CMWord now=cm_accounting_ticks(c,0x946f8,0xa50d8,0xa50dc);
            timer_accounting_services s=cm_accounting(c);
            timer_accounting_end(&s,now);timer_accounting_phase(&s,0,0);
        }
    }
    c->out->daif&=~UINT64_C(0x80);
}
static CMWord cm_deadline(ClockMux *c,CMWord output)
{
    unsigned enabled=cm_irq_disable(c);
    uint32_t occupied=(uint32_t)cm_read(c,0x968b8,0x50aac8,4);
    uint32_t acquire;
    if(occupied)acquire=0x20002;
    else{
        cm_write_width(c,0x968d4,0x50aac8,4,enabled+1);
        acquire=0;
    }
    CMWord head=cm_read(c,0x9cccc,0xda248,8),value=UINT64_C(0x80000010);
    if(head){
        CMWord vt=cm_read(c,0x9cce0,0xd9d08,8);
        CMWord timestamp=cm_read(c,0x9cce4,head+0x10,8);
        CMWord fn=cm_read(c,0x9cce8,vt+0x30,8);
        CMWord converted=cm_call(c,0x9ccec,fn,0xd9d08,timestamp,0,0,3,0x9ccf0);
        cm_write(c,0x9ccf4,output,converted);value=0;
    }
    if(!acquire){
        uint32_t token=(uint32_t)cm_read(c,0x968e0,0x50aac8,4);
        cm_write_width(c,0x968ec,0x50aac8,4,0);
        cm_irq_restore(c,token-1);
    }
    return value;
}
static CMWord cm_max_signed(CMWord a,CMWord b)
{
    return (int64_t)a>(int64_t)b?a:b;
}
static CMWord cm_dispatch(ClockMux *c,const CMWord r[31],CMWord sp)
{
    CMWord object=r[0],arg=r[2],value=0,pointer,clock,timestamp;
    uint32_t index=(uint32_t)r[1]-1;
    if(index>7)return UINT64_C(0x80000003);
    CMWord entry=0x99bd8+4*cm_read(c,0x99bc0,0xb424e + index,1);
    switch(entry){
    case 0x99bd8:
        if(!cm_read(c,0x99bd8,object+0x38,8))cm_write(c,0x99be8,object+0x38,0xd9d08);
        if(!cm_read(c,0x99bec,object+0x40,8))cm_write(c,0x99bfc,object+0x40,0xda328);
        pointer=cm_read(c,0x99c00,object+0x20,8);
        if(pointer){
            value=cm_init(c,pointer,0x99c0c);if((uint32_t)value)return value;
            pointer=cm_read(c,0x99c10,object+0x20,8);timestamp=cm_time(c,pointer,0x99c18);
            clock=cm_read(c,0x99c18,object+0x38,8);
            if(cm_read(c,0x99c1c,object+0x30,4)==1){
                value=cm_time(c,clock,0x99c34);
                cm_write(c,0x99c34,object+0x58,value);cm_write(c,0x99c34,object+0x60,timestamp);
            }else (void)cm_set_time(c,clock,timestamp,0x99d54);
        }
        pointer=cm_read(c,0x99d54,object+0x28,8);
        if(pointer){value=cm_init(c,pointer,0x99d60);if((uint32_t)value)return value;}
        return 0;
    case 0x99c3c:
        value=cm_deadline(c,sp-0x38);
        if((uint32_t)value)cm_write(c,0x99c48,object+0x50,0);
        else{
            timestamp=cm_read(c,0x99ca4,sp-0x38,8);
            pointer=cm_read(c,0x99ca8,object+0x28,8);
            cm_write(c,0x99cac,object+0x50,timestamp);
            if(pointer){
                (void)cm_command(c,pointer,0x3e,1,0xa53fc,0x99cb8,1);
                pointer=cm_read(c,0x99cb8,object+0x28,8);
                (void)cm_arm_at(c,pointer,timestamp,0x99cc4);
            }
        }
        if(cm_read(c,0x99cc4,object+0x20,8)){
            clock=cm_read(c,0x99ccc,object+0x38,8);
            value=cm_time(c,clock,0x99cd4);cm_write(c,0x99cd4,object+0x48,value);
        }
        return 0;
    case 0x99c50:
        pointer=cm_read(c,0x99c50,object+0x20,8);
        if(pointer){
            timestamp=cm_time(c,pointer,0x99c5c);
            CMWord mode=cm_read(c,0x99c5c,object+0x30,4);
            if(mode==1){
                clock=cm_read(c,0x99c6c,object+0x38,8);
                if((uint32_t)arg==0x10){
                    CMWord base=cm_read(c,0x99c78,object+0x58,8);
                    CMWord previous=cm_read(c,0x99c78,object+0x60,8);
                    CMWord floor=cm_read(c,0x99c7c,object+0x48,8);
                    value=cm_max_signed(floor,base+timestamp-previous);
                }else{
                    (void)cm_command(c,clock,3,0,0x99cf8,0x99cfc,0);
                    clock=cm_read(c,0x99cfc,object+0x38,8);
                    CMWord floor=cm_read(c,0x99d00,object+0x48,8);
                    cm_write(c,0x99d04,object+0x60,timestamp);
                    value=cm_time(c,clock,0x99d0c);
                    clock=cm_read(c,0x99d0c,object+0x38,8);
                    value=cm_max_signed(floor,value);cm_write(c,0x99d18,object+0x58,value);
                }
            }else{
                CMWord floor=cm_read(c,0x99cdc,object+0x48,8);
                clock=cm_read(c,0x99ce0,object+0x38,8);value=cm_max_signed(floor,timestamp);
            }
            (void)cm_set_time(c,clock,value,0x99d24);
        }
        timestamp=cm_read(c,0x99d24,object+0x50,8);
        if(timestamp){
            pointer=cm_read(c,0x99d2c,object+0x40,8);
            (void)cm_arm_at(c,pointer,timestamp,0x99d34);
        }
        pointer=cm_read(c,0x99d34,object+0x28,8);
        if(!pointer)return 0; /* actual99d34 loaded the null pointer into X0 */
        (void)cm_command(c,pointer,0x3e,0,0x99d44,0x99d48,0);return 0;
    case 0x99c94:return UINT64_C(0x80000003);
    case 0x99c9c:{
        CMWord vt=cm_read(c,0xa58dc,object,8);
        CMWord fn=cm_read(c,0xa58e4,vt+arg*8,8);
        cm_write(c,0xa58e8,r[3],fn);return 0;
    }
    case 0x99d68:return 0;
    default:cm_stop(c,ARCH_TIMER_UNSUPPORTED,entry,entry,0);return 0;
    }
}
int runtime_clock_mux_reference(const CMWord r[31],CMWord sp,CMWord daif,
                                 timer_read_fn read,timer_write_fn write,
                                 timer_arch_fn architecture,arch_timer_invoke_fn invoke,
                                 void *opaque,clock_mux_result *out)
{
    if(!out)return ARCH_TIMER_INVALID_ARGUMENT;
    memset(out,0,sizeof(*out));out->stop=0x99b98;out->daif=daif;
    if(!r||!read||!write||!architecture){out->status=ARCH_TIMER_INVALID_ARGUMENT;return out->status;}
    ClockMux c;
    memset(&c,0,sizeof(c));c.read=read;c.write=write;c.architecture=architecture;
    c.invoke=invoke;c.opaque=opaque;c.out=out;
    if(setjmp(c.stop))return out->status;
    out->value=cm_dispatch(&c,r,sp);out->stop=r[30];out->returned=1;
    return ARCH_TIMER_RETURNED;
}
int runtime_clock_deadline_reference(CMWord output,CMWord caller_return,CMWord daif,
                                      timer_read_fn read,timer_write_fn write,
                                      timer_arch_fn architecture,arch_timer_invoke_fn invoke,
                                      void *opaque,clock_mux_result *out)
{
    if(!out)return ARCH_TIMER_INVALID_ARGUMENT;
    memset(out,0,sizeof(*out));out->stop=0x9ccb0;out->daif=daif;
    if(!read||!write||!architecture){out->status=ARCH_TIMER_INVALID_ARGUMENT;return out->status;}
    ClockMux c;
    memset(&c,0,sizeof(c));c.read=read;c.write=write;c.architecture=architecture;
    c.invoke=invoke;c.opaque=opaque;c.out=out;
    if(setjmp(c.stop))return out->status;
    out->value=cm_deadline(&c,output);out->stop=caller_return;out->returned=1;
    return ARCH_TIMER_RETURNED;
}
