#include "mmu_runtime_cache_controller.h"
#include <stdlib.h>
#include "mmu_runtime_timer.h"
#include "mmu_runtime_timer_accounting.h"
#define runtime_heap_reference cache_control_retained_heap_prefix
#include "mmu_runtime_heap.c"
#undef runtime_heap_reference

typedef struct {
    const mapper_bus *bus;cache_control_result *out;
    cache_control_invoke invoke;void *opaque;U ttbr,daif;
    Heap allocator;jmp_buf escape;
} Control;
static _Thread_local Control *control_active;
static void cc_halt(Control*c,unsigned status,U pc,U address,U width)
{c->out->status=status;c->out->stop=pc;c->out->missing=address;c->out->width=width;longjmp(c->escape,1);}
static U cc_read(Control*c,U pc,U address,unsigned width)
{
    U value=0;if(!c->bus->read||!c->bus->read(c->bus->opaque,pc,address,width,&value))cc_halt(c,1,pc,address,width);
    c->out->reads++;return width<8?value&((UINT64_C(1)<<(8*width))-1):value;
}
static void cc_write(Control*c,U pc,U address,U value,unsigned width)
{
    if(width<8)value&=(UINT64_C(1)<<(8*width))-1;
    if(!c->bus->write||!c->bus->write(c->bus->opaque,pc,address,width,value))cc_halt(c,2,pc,address,width);
    c->out->writes++;
}
static U cc_action(Control*c,unsigned kind,U pc,U operand)
{
    U value=0;if(!c->bus->action||!c->bus->action(c->bus->opaque,kind,pc,operand,&value)){
        U missing=operand;
        if(kind==MAPPER_MSR){
            switch(pc){
            case 0x96eb0:case 0x96e60:case 0x971f0:missing=UINT64_C(0xd51ff4c8);break;
            case 0x9709c:case 0x96e64:case 0x97204:missing=UINT64_C(0xd51df708);break;
            case 0x95250:missing=UINT64_C(0xd518f169);break;
            case 0x9525c:missing=UINT64_C(0xd518fa09);break;
            case 0x95274:missing=UINT64_C(0xd51dfdc9);break;
            case 0x952cc:case 0x952f4:missing=UINT64_C(0xd518fa29);break;
            case 0x952dc:missing=UINT64_C(0xd518f329);break;
            case 0x952e8:missing=UINT64_C(0xd518f429);break;
            case 0x95318:missing=UINT64_C(0xd518f148);break;
            case 0x95338:missing=UINT64_C(0xd51be008);break;
            case 0xa5828:missing=UINT64_C(0xd518f809);break;
            }

        }
        cc_halt(c,3,pc,missing,kind==MAPPER_MRS||kind==MAPPER_MSR?8:0);
    }
    c->out->actions++;
    if(kind==MAPPER_DAIFSET)c->daif|=operand<<6;
    if(kind==MAPPER_DAIFCLR)c->daif&=~(operand<<6);
    return value;
}
static unsigned cc_variant(Control*);
static void cc_spin_take(Control*,U);
static U cc_spin_drop(Control*,U);
static int cc_timer_read(void*,U,U,unsigned,U*);
static int cc_timer_write(void*,U,U,unsigned,U);
static int cc_timer_arch(void*,U,unsigned,U*);
static U cc_call(Control*c,U pc,U target,U a,U b,U d,U e,U mask,U ret)
{
    cache_control_call call={pc,target,{a,b,d,e},mask,ret};cache_control_callee result={0};
    c->out->pending=call;c->out->calls++;
    if(target==0x94644){
        timer_result timer;
        runtime_timer_reference(target,a,b,d,e,ret,c->daif,
            cc_timer_read,cc_timer_write,cc_timer_arch,c,&timer);
        c->daif=timer.daif;
        if(timer.status)cc_halt(c,timer.status,timer.stop,timer.missing,timer.missing_size);
        return timer.value;
    }
    if(target==0x96ec4)return cc_action(c,MAPPER_MRS,0x96ec4,UINT64_C(0xd53ff4c0));
    if(target==0x970b0)return cc_action(c,MAPPER_MRS,0x970b0,UINT64_C(0xd53df700));
    if(target==0x96ecc)return a; /* actual RET: do not replace X0. */
    if(target==0x96ed0)return 0; /* actual MOV W0,WZR; RET */
    if(target==0x96ef0){U base=cc_read(c,0x96ef0,a+8,8);return cc_read(c,0x96efc,base+0x320008,8);}
    if(target==0x96ed4){U base=cc_read(c,0x96ed4,a+8,8);cc_write(c,0x96ee4,a+0x40,b,4);
        cc_write(c,0x96ee8,base+0x320008,(uint32_t)b,8);return a;}
    if(target==0x96f64||target==0x96f04){
        if(target==0x96f04)cc_write(c,0x96f18,a+0x48,b,1);
        unsigned variant=cc_variant(c);
        U base=cc_read(c,target==0x96f64?0x96f7c:0x96f24,a+8,8);
        U offset=0x51838+(variant==0x17?0x3e0:0);
        U bits=cc_read(c,target==0x96f64?0x96f84:0x96f2c,base+offset,8);
        U mask=variant==0x17?UINT64_C(0x400000000000):UINT64_C(0x100000);
        if(target==0x96f64)return !!(bits&mask);
        cc_write(c,0x96f58,base+offset,(bits&~mask)|((uint32_t)b?mask:0),8);return variant;
    }
    if(target==0x96e98||target==0x97084){
        cc_spin_take(c,a+0x44);
        cc_action(c,MAPPER_MSR,target==0x96e98?0x96eb0:0x9709c,(uint32_t)b);
        cc_write(c,target==0x96e98?0x96eb8:0x970a4,a+(target==0x96e98?0x34:0x38),b,4);
        return cc_spin_drop(c,a+0x44);
    }
    if(!c->invoke||!c->invoke(c->opaque,&call,&result)||!result.returned||result.status)
        cc_halt(c,result.status?result.status:4,result.stop?result.stop:target,result.missing,result.width);
    return result.value;
}
static U cc_virtual(Control*c,U object,U vptr_pc,U slot_pc,U call_pc,U slot,U a1,U mask,U ret)
{U table=cc_read(c,vptr_pc,object,8),method=cc_read(c,slot_pc,table+slot,8);return cc_call(c,call_pc,method,object,a1,0,0,mask,ret);}
static U cc_ticks(Control*c,U vptr_pc,U slot_pc,U call_pc)
{
    U table=cc_read(c,vptr_pc,0xd9d08,8),method=cc_read(c,slot_pc,table+24,8);
    return cc_call(c,call_pc,method,0xd9d08,0,0,0,1,call_pc+4);
}
static unsigned cc_disable(Control*);
static U cc_accounting_read(void*host,U pc,U address,unsigned width){return cc_read(host,pc,address,width);}
static void cc_accounting_write(void*host,U pc,U address,unsigned width,U value){cc_write(host,pc,address,value,width);}
static U cc_accounting_ticks(void*host,U vp,U slot,U call){return cc_ticks(host,vp,slot,call);}
static unsigned cc_accounting_disable(void*host){return cc_disable(host);}
static void cc_accounting_external(void*host,U pc,U target,U a,U b)
{
    Control*c=host;c->out->pending=(cache_control_call){pc,target,{a,b,0,0},3,pc+4};
    cc_halt(c,4,pc,target,0);
}
static timer_accounting_services cc_accounting(Control*c)
{
    timer_accounting_services s={c,cc_accounting_read,cc_accounting_write,
        cc_accounting_ticks,cc_accounting_disable,cc_accounting_external};return s;
}
static int cc_timer_read(void*host,U pc,U address,unsigned width,U*value)
{*value=cc_read(host,pc,address,width);return 1;}
static int cc_timer_write(void*host,U pc,U address,unsigned width,U value)
{cc_write(host,pc,address,value,width);return 1;}
static int cc_timer_arch(void*host,U pc,unsigned reg,U*value)
{
    Control*c=host;
    if(reg!=TIMER_CNTPCT_EL0||pc!=0x94644)cc_halt(c,4,pc,reg,8);
    *value=cc_action(c,MAPPER_MRS,pc,UINT64_C(0xd53be028));return 1;
}
static unsigned cc_disable(Control*c)
{
    U old=c->daif;cc_action(c,MAPPER_DAIFSET,0x94670,2);
    if(!(old&128)&&(cc_read(c,0x94684,0xb0380,1)&4)){
        U object=cc_read(c,0x94690,0x50ab18,8);
        if(object){
            U now=cc_ticks(c,0x946a0,0xa50d8,0xa50dc);
            object=cc_read(c,0x946a8,0x50ab18,8);
            timer_accounting_services service=cc_accounting(c);
            timer_accounting_start(&service,object,now);
        }
    }return !(old&128);
}
static void cc_restore(Control*c,unsigned enabled)
{
    if(!enabled)return;
    if(cc_read(c,0x946dc,0xb0380,1)&4){
        U object=cc_read(c,0x946e8,0x50ab18,8);
        if(object){
            U now=cc_ticks(c,0x946f8,0xa50d8,0xa50dc);
            timer_accounting_services service=cc_accounting(c);
            timer_accounting_end(&service,now);timer_accounting_phase(&service,0,0);
        }
    }cc_action(c,MAPPER_DAIFCLR,0x94708,2);
}
/* 95344's two-word CPU classification is private stack output. Its +4 word
 * is returned by 95440. Both architectural observations are independent. */
typedef struct {uint32_t revision,family;} CPUClass;
static CPUClass cc_classify(Control*c)
{
    uint32_t midr=(uint32_t)cc_action(c,MAPPER_MRS,0x95354,UINT64_C(0xd5380008));
    U mpidr=cc_action(c,MAPPER_MRS,0x9535c,UINT64_C(0xd53800ab));
    unsigned affinity=(unsigned)(mpidr>>16)&255;
    if((midr&UINT32_C(0xff0f0000))!=UINT32_C(0x610f0000)||affinity>3)
        cc_halt(c,4,0x9542c,0xa5324,0);
    CPUClass cpu={midr>>8&15,0x15+affinity};
    uint32_t part=midr&0xfff0;
    if(affinity==0){
        cpu.revision=midr>>8&31;
        if(part==0x150||part==0xd0){cpu.family=0x18;cpu.revision+=2;}
        else if(midr&0x2000){cpu.family=0x18;cpu.revision=midr>>8&15;}
    }else if(affinity==1)cpu.revision=midr>>8&31;
    else if(affinity==2&&(part==0x140||part==0xe0))cpu.revision=(midr>>8&31)+2;
    return cpu;
}
static unsigned cc_variant(Control*c){return cc_classify(c).family;}
/* 968A4/968E0 use an IRQ token in the actual object word. The setter ignores
 * the take result and executes its unconditional unlock, as the target does. */
static void cc_spin_take(Control*c,U lock)
{
    unsigned enabled=cc_disable(c);
    if(cc_read(c,0x968b8,lock,4))return;
    cc_write(c,0x968d4,lock,enabled+1,4);
}
static U cc_spin_drop(Control*c,U lock)
{
    uint32_t token=(uint32_t)cc_read(c,0x968e0,lock,4)-1;
    cc_write(c,0x968ec,lock,0,4);cc_restore(c,token);return token;
}
static void cc_tuning(Control*c,U object,U table)
{
    /* A5398 copies the same-image length-prefixed default into a private
     * stack word initialized toffffffff. Read the declaration, not a guessed
     * hardware selector. This fixed target declaration has length4. */
    U length=cc_read(c,0xa5398,0xdaa0f,4);
    if(length!=4)cc_halt(c,4,0xa53ac,length,0);
    uint32_t selector=0;
    for(unsigned j=0;j<4;j++)selector|=(uint32_t)cc_read(c,0x93810,0xdaa13+j,1)<<(8*j);
    if(selector==UINT32_MAX)selector=255;
    unsigned enabled=cc_disable(c);U old_f=c->daif&64;
    cc_action(c,MAPPER_DAIFSET,0x97254,1);
    int32_t count=(int32_t)cc_read(c,0x97258,table+8,4);
    U chosen32=0,chosen64=0;
    for(U offset=0;count>0&&offset<(U)(uint32_t)count*8;offset+=8){
        U entries=cc_read(c,0x9727c,table,8),entry=cc_read(c,0x97280,entries+offset,8);
        uint32_t version=(uint32_t)cc_read(c,0x97284,entry+4,4);
        if(version>selector)continue;
        unsigned is64=(unsigned)cc_read(c,0x97290,entry+1,1)&1;
        U *chosen=is64?&chosen64:&chosen32;
        if(*chosen&&version<=(uint32_t)cc_read(c,is64?0x972b4:0x9729c,*chosen+4,4))continue;
        *chosen=entry;
    }
    if(chosen32){
        U cursor=chosen32+16,index=0;
        for(;;){
            uint32_t raw=(uint32_t)cc_read(c,0x972dc,cursor-8,4);
            if((uint32_t)(raw<<5)==UINT32_C(0xffffffe0))break;
            if(index>=cc_read(c,0x972e8,chosen32+3,1))break;
            U base=cc_read(c,0x972f4,object+8,8);
            int32_t offset=(int32_t)(raw<<5)>>5;
            U clear=cc_read(c,0x972fc,cursor-4,4),set=cc_read(c,0x972fc,cursor,4);
            U address=base+(U)(uint32_t)offset,value=cc_read(c,0x97300,address,4);
            cc_write(c,0x97314,address,(uint32_t)(value&~clear)|set,4);
            cursor+=12;index++;
        }
    }
    if(chosen64){
        U cursor=chosen64+12,index=0;
        for(;;){
            uint32_t raw=(uint32_t)cc_read(c,0x9732c,cursor-4,4);
            if((uint32_t)(raw<<5)==UINT32_C(0xffffffe0))break;
            if(index>=cc_read(c,0x97338,chosen64+3,1))break;
            U base=cc_read(c,0x97344,object+8,8);
            int32_t offset=(int32_t)(raw<<5)>>5;
            U clear=cc_read(c,0x9734c,cursor,8),set=cc_read(c,0x9734c,cursor+8,8);
            U address=base+(U)(uint32_t)offset,value=cc_read(c,0x97350,address,8);
            cc_write(c,0x97364,address,(value&~clear)|set,8);
            cursor+=20;index++;
        }
    }
    cc_action(c,MAPPER_DSB,0x9736c,0);cc_action(c,MAPPER_ISB,0x97370,0);
    cc_action(c,old_f?MAPPER_DAIFSET:MAPPER_DAIFCLR,old_f?0x97384:0x9737c,1);
    cc_restore(c,enabled);
}

/* Native allocator and serialized mutex bridge. These reuse algorithms,
 * not another component's allocations or successful output. */
static int cc_heap_backed(U address,unsigned width)
{
    Control*c=control_active;U value;
    for(unsigned j=0;j<width;j+=8){unsigned n=width-j;if(n>8)n=8;
        if(!c->bus->read||!c->bus->read(c->bus->opaque,0,address+j,n,&value))return 0;}
    return 1;
}
static U cc_heap_read(U address,unsigned width){return cc_read(control_active,0,address,width);}
static void cc_heap_write(U address,U low,U high,unsigned width)
{
    for(unsigned j=0;j<width;j+=8){unsigned n=width-j;if(n>8)n=8;
        cc_write(control_active,0,address+j,j?high:low,n);}
}
static void cc_heap_error(Control*c,int error)
{cc_halt(c,error==100?1:error==101?2:4,c->out->heap.stop,c->out->heap.missing,c->out->heap.missing_size);}
static U cc_allocate(Control*c,U request)
{
    Heap*h=&c->allocator;int error=setjmp(h->escape);if(error)cc_heap_error(c,error);
    U guard=get(h,0xd9cb0,8,0x9f328),token=take_lock(h,0x50ac70);
    U heap=get(h,0x50ae20,8,0x9f33c);if(!heap)stop(h,0x9f388,1);
    if(get(h,0xd9cb0,8,0x9f360)!=guard)stop(h,0x9f428,2);
    heap=get(h,0x50ae20,8,0x9f4bc);
    U result=allocate(h,heap,request);drop_lock(h,0x50ac70,token);c->out->allocations++;return result;
}
static U cc_lock(Control*c,U object)
{Heap*h=&c->allocator;int error=setjmp(h->escape);if(error)cc_heap_error(c,error);return take_lock(h,object);}
static void cc_unlock(Control*c,U object,U token)
{Heap*h=&c->allocator;int error=setjmp(h->escape);if(error)cc_heap_error(c,error);drop_lock(h,object,token);}
static int cc_callback_read(void *host,U pc,U address,size_t width,unsigned char *bytes)
{
    Control*c=host;for(size_t j=0;j<width;j+=8){unsigned n=(unsigned)(width-j);if(n>8)n=8;
        U value=cc_read(c,pc,address+j,n);for(unsigned k=0;k<n;k++)bytes[j+k]=(unsigned char)(value>>(8*k));}return 1;
}
static int cc_callback_write(void *host,U pc,U address,size_t width,const unsigned char *bytes)
{
    Control*c=host;for(size_t j=0;j<width;j+=8){unsigned n=(unsigned)(width-j);if(n>8)n=8;U value=0;
        for(unsigned k=0;k<n;k++)value|=(U)bytes[j+k]<<(8*k);
        cc_write(c,pc,address+j,value,n);
    }return 1;
}
static int cc_callback_invoke(void *host,U pc,U target,U a,U *result)
{
    Control*c=host;U value=0;
    if(target==0xa575c)value=cc_allocate(c,16);
    else if(target==0x9baa8){value=cc_lock(c,a);if(value)cc_halt(c,4,pc,target,0);}
    else if(target==0x9b964)cc_unlock(c,a,0);
    else cc_halt(c,4,pc,target,0);
    if(result)*result=value;
    return 1;
}
static void cc_callback(Control*c)
{
    ane_callback_bus bus={c,cc_callback_read,cc_callback_write,cc_callback_invoke};
    if(ane_callback_register(&bus,0x970c8,4,&c->out->callback))
        cc_halt(c,c->out->callback.stop_kind,c->out->callback.stop_pc,c->out->callback.stop_address,0);
}
static void cc_registry_add(Control*c,uint32_t tag,uint32_t flags,U function,U argument);
static void cc_registry_init(Control*c)
{
    U token=cc_lock(c,0xda0e8);
    if(!(cc_read(c,0xa02d4,0x50aaf0,1)&1)){
        cc_write(c,0xa0300,0x50aaf0,1,1);
        cc_registry_add(c,0x43737472,0x101,0xa085c,0xda098);
        cc_registry_add(c,0x43766572,0x200,0xa0a44,0);
        cc_registry_add(c,0x4374696d,0x100,0xa0aac,0);
        cc_registry_add(c,0x43726738,0x401,0xa0988,0);
        cc_registry_add(c,0x43637374,0x400,0xa08b4,0);
    }cc_unlock(c,0xda0e8,token);
}
static void cc_registry_add(Control*c,uint32_t tag,uint32_t flags,U function,U argument)
{
    U node=cc_allocate(c,40);if(!node)cc_halt(c,4,0xa02b0,0xa51f4,0);
    cc_write(c,0xa025c,node,(U)tag|((U)flags<<32),8);
    cc_write(c,0xa0260,node+8,function,8);cc_write(c,0xa0260,node+16,argument,8);
    cc_registry_init(c);U token=cc_lock(c,0xda0e8),tail=cc_read(c,0xa0278,0xda068,8);
    cc_write(c,0xa0288,node+24,0,8);cc_write(c,0xa028c,node+32,tail,8);
    cc_write(c,0xa0290,tail,node,8);cc_write(c,0xa0294,0xda068,node+24,8);
    cc_unlock(c,0xda0e8,token);
}
static void cc_initialize(Control*c,U object,unsigned mapped)
{
    if(!mapped){
    cc_write(c,0x96c54,object+16,0x600000,8);
    U flags=cc_read(c,0x96bb4,object+24,1);
    if(!(flags&1)){
        U base=cc_read(c,0x96bc0,object+8,8);
        if(base){
            U length=cc_read(c,0x96bc8,object+16,8);
            int status=runtime_device_map(c->bus,base,length?length:1,c->ttbr,c->daif,&c->out->mapper);
            c->daif=c->out->mapper.daif;
            if(status)cc_halt(c,status,c->out->mapper.stop,c->out->mapper.address,c->out->mapper.width);
            if(!c->out->mapper.value)cc_halt(c,4,0x96bf8,0xa51f4,0);
            flags=cc_read(c,0x96bdc,object+24,1);cc_write(c,0x96be0,object+8,c->out->mapper.value,8);
        }
    }cc_write(c,0x96bec,object+24,flags|1,1);
    }
    cc_write(c,0x96c6c,object+48,cc_read(c,0x96c64,0xecdb0,4),4);
    cc_tuning(c,object,cc_read(c,0x970b8,object+32,8));
    cc_tuning(c,object,cc_read(c,0x970c0,object+40,8));
    cc_callback(c);if(c->out->callback.x0){c->out->value=c->out->callback.x0;return;}
    cc_registry_add(c,0x43617343,0x101,0x97150,object);
    U value=cc_virtual(c,object,0xa552c,0x96cb4,0x96cb8,0x20,0,1,0x96cbc);
    cc_write(c,0x96cc0,object+0x34,value,4);
    value=cc_virtual(c,object,0x96cbc,0x96cc8,0x96ccc,0x68,0,1,0x96cd0);cc_write(c,0x96cd4,object+0x38,value,4);
    value=cc_virtual(c,object,0x96cd0,0x96cdc,0x96ce0,0x30,0,1,0x96ce4);cc_write(c,0x96ce8,object+0x3c,value,4);
    value=cc_virtual(c,object,0x96ce4,0x96cf0,0x96cf4,0x40,0,1,0x96cf8);cc_write(c,0x96cfc,object+0x40,value,4);
    value=cc_virtual(c,object,0x96cf8,0x96d04,0x96d08,0x50,0,1,0x96d0c);cc_write(c,0x96d10,object+0x48,value,1);
    (void)cc_virtual(c,object,0x96d0c,0x96d18,0x96d20,0x18,1,3,0x96d24);
    cc_write(c,0x96d28,object+0x44,0,4);c->out->value=0;
}
/* A3CC8 returns a policy predicate, not a device completion. */
static unsigned cc_policy(Control*c,uint32_t argument)
{
    U aidr=cc_action(c,MAPPER_MRS,0xa3cc8,UINT64_C(0xd53900e9))&12;
    if(argument<=9)return cc_read(c,0xa3cdc,0xda1f0,4)==16&&aidr!=0;
    if(argument>31||aidr)return 1;
    return cc_read(c,0xa3d08,0xda230,4)==2;
}
static void cc_device_gate(Control*c,U object,uint32_t enabled)
{
    U control=cc_action(c,MAPPER_MRS,0x97194,UINT64_C(0xd53df1c8));
    if(!(control&(UINT64_C(1)<<35)))return;
    U base=cc_read(c,0x9719c,object+8,8);
    U value=cc_read(c,0x971a8,base+0x350000,8);
    cc_write(c,0x971bc,base+0x350000,(value&~UINT64_C(0x8000))|(enabled?0x8000:0),8);
}
static void cc_conditional_restore(Control*c,U object)
{
    cc_spin_take(c,object+0x44);
    if((uint32_t)cc_read(c,0x971e0,object+0x34,4)==UINT32_MAX)
        cc_action(c,MAPPER_MSR,0x971f0,1);
    if((uint32_t)cc_read(c,0x971f4,object+0x38,4)==UINT32_MAX)
        cc_action(c,MAPPER_MSR,0x97204,1);
    (void)cc_spin_drop(c,object+0x44);
}
static U cc_file_word(Control*c,U declaration,U length_pc,unsigned expected)
{
    U length=cc_read(c,length_pc,declaration,4),value=0;
    if(length!=expected)cc_halt(c,4,0x936d0,length,0);
    for(unsigned j=0;j<expected;j++)value|=cc_read(c,0x93810,declaration+4+j,1)<<(8*j);
    return value;
}
static void cc_cpu_aux(Control*c)
{
    U value=cc_action(c,MAPPER_MRS,0xa581c,UINT64_C(0xd538f809));
    cc_action(c,MAPPER_MSR,0xa5828,(value&UINT64_C(0xfffffff8ffffffff))|UINT64_C(0x400000000));
}
/* 951C0 executes its actual length-prefixed file policy, CPU classification,
 * private register RMWs and final optional CNTFRQ write. No value is a default
 * hardware read: every MRS is an independent Bus architectural operation. */
static void cc_cpu_policy(Control*c)
{
    U flag_a=cc_file_word(c,0xda90e,0x951d4,1);
    U flag_b=cc_file_word(c,0xda905,0x951ec,1);
    CPUClass cpu=cc_classify(c);uint32_t revision=cpu.revision;
    unsigned common=0,features=0;
    if(cpu.family==0x17){
        uint32_t delta=revision-2;
        if(!delta)flag_a=0;
        if((revision&~1U)==2){
            if(flag_b){U v=cc_action(c,MAPPER_MRS,0x95248,UINT64_C(0xd538f169));cc_action(c,MAPPER_MSR,0x95250,v|UINT64_C(0x400000000000));}
            U v=cc_action(c,MAPPER_MRS,0x95254,UINT64_C(0xd538fa09));cc_action(c,MAPPER_MSR,0x9525c,v|UINT64_C(0x4000000000000));
            cc_cpu_aux(c);
            if(flag_a){v=cc_action(c,MAPPER_MRS,0x9526c,UINT64_C(0xd53dfdc9));cc_action(c,MAPPER_MSR,0x95274,v|0x400);}
        }
        common=delta<3;
    }else if(cpu.family==0x18){features=revision==2;common=!features&&revision<=4;}
    else if(cpu.family==0x15&&!revision)features=1;
    if(features){
        U v;
        if(flag_b){v=cc_action(c,MAPPER_MRS,0x952c4,UINT64_C(0xd538fa29));cc_action(c,MAPPER_MSR,0x952cc,v|0x100000);}
        v=cc_action(c,MAPPER_MRS,0x952d0,UINT64_C(0xd538f329));cc_action(c,MAPPER_MSR,0x952dc,v|4);
        v=cc_action(c,MAPPER_MRS,0x952e0,UINT64_C(0xd538f429));cc_action(c,MAPPER_MSR,0x952e8,v|UINT64_C(0x8000000000));
        v=cc_action(c,MAPPER_MRS,0x952ec,UINT64_C(0xd538fa29));cc_action(c,MAPPER_MSR,0x952f4,v|0xa0000);
        cc_cpu_aux(c);common=revision<5;
    }
    if(common){U tcr=cc_action(c,MAPPER_MRS,0x95304,UINT64_C(0xd5382048));
        if(!(tcr&0xc000)){U v=cc_action(c,MAPPER_MRS,0x95310,UINT64_C(0xd538f148));cc_action(c,MAPPER_MSR,0x95318,v|UINT64_C(0x400000000));}}
    uint32_t frequency=(uint32_t)cc_file_word(c,0xda8b4,0x95324,4);
    if(frequency)cc_action(c,MAPPER_MSR,0x95338,frequency);
}
static void cc_command4(Control*c,U object,uint32_t argument)
{
    if(cc_read(c,0x96d44,0xda1f0,4)==16||cc_policy(c,argument)){
        cc_conditional_restore(c,object);return;
    }
    if(argument==8&&cc_read(c,0x96d68,0xda234,4)==2){
        cc_device_gate(c,object,0);cc_conditional_restore(c,object);return;
    }
    cc_spin_take(c,object+0x44);
    cc_action(c,MAPPER_MSR,0x96e60,UINT32_MAX);
    cc_action(c,MAPPER_MSR,0x96e64,UINT32_MAX);
    (void)cc_spin_drop(c,object+0x44);cc_device_gate(c,object,0);
}
static void cc_command5(Control*c,U object,uint32_t argument)
{
    if(!(cc_policy(c,argument)&1)){
        cc_cpu_policy(c);
        U current=cc_read(c,0x96d98,0xecdb0,4),previous=cc_read(c,0x96d9c,object+0x30,4);
        if(current!=previous){
            cc_tuning(c,object,cc_read(c,0x970b8,object+0x20,8));
            if(cc_read(c,0x96db4,0xecdc8,8)==UINT64_C(0xbaadf1ac))
                cc_tuning(c,object,cc_read(c,0x970c0,object+0x28,8));
            cc_write(c,0x96dd0,object+0x30,current,4);
        }
        cc_device_gate(c,object,1);
    }
    const U slot[]={0x60,0x18,0x28,0x38,0x48};
    const U field[]={0x38,0x34,0x3c,0x40,0x48};
    for(unsigned j=0;j<5;j++){
        U base_pc=0x96de0+j*0x14,vtable=cc_read(c,base_pc,object,8);
        U value=cc_read(c,base_pc+4,object+field[j],j==4?1:4);
        U method=cc_read(c,base_pc+12,vtable+slot[j],8);
        (void)cc_call(c,base_pc+16,method,object,value,0,0,3,base_pc+20);
    }
}
static int cc_run(const mapper_bus *bus,const U registers[31],U receiver,U table,U ttbr,U daif,
    cache_control_invoke invoke,void *opaque,cache_control_result *out,unsigned tuning)
{
    memset(out,0,sizeof(*out));Control *c=calloc(1,sizeof(*c));if(!c){out->status=4;return 4;}
    c->bus=bus;c->out=out;c->invoke=invoke;c->opaque=opaque;c->ttbr=ttbr;c->daif=daif;
    c->allocator.read=cc_heap_read;c->allocator.write=cc_heap_write;
    c->allocator.backed=cc_heap_backed;c->allocator.out=&out->heap;
    Control *previous=control_active;control_active=c;
    if(!setjmp(c->escape)){
        if(!bus||(daif&~UINT64_C(0x3c0)))cc_halt(c,4,tuning==1?0x97218:tuning==2?0x96c64:0x96c14,0,0);
        if(tuning==1){cc_tuning(c,receiver,table);out->returned=1;}
        else if(tuning==2){cc_initialize(c,receiver,1);out->stop=table;out->returned=1;}
        else{
            uint32_t command=(uint32_t)registers[1];
            if((uint32_t)(command-1)>7)out->value=UINT32_C(0x80000003);
            else if(command==1)cc_initialize(c,registers[0],0);
            else if(command==2||command==3)out->value=0;
            else if(command==6||command==7)out->value=UINT32_C(0x80000003);
            else if(command==4){cc_command4(c,registers[0],(uint32_t)registers[2]);out->value=0;}
            else if(command==5){cc_command5(c,registers[0],(uint32_t)registers[2]);out->value=0;}
            else if(command==8){U vtable=cc_read(c,0xa58dc,registers[0],8);
                U method=cc_read(c,0xa58e4,vtable+(registers[2]<<3),8);
                cc_write(c,0xa58e8,registers[3],method,8);out->value=0;}
            out->stop=registers[30];out->returned=1;
        }
    }
    out->daif=c->daif;control_active=previous;free(c);return out->status;
}
int runtime_cache_controller(const mapper_bus *bus,const U registers[31],U ttbr,U daif,
    cache_control_invoke invoke,void *opaque,cache_control_result *out)
{return cc_run(bus,registers,0,0,ttbr,daif,invoke,opaque,out,0);}
int runtime_cache_controller_tuning(const mapper_bus *bus,U receiver,U table,U daif,
    cache_control_invoke invoke,void *opaque,cache_control_result *out)
{return cc_run(bus,NULL,receiver,table,0,daif,invoke,opaque,out,1);}
int runtime_cache_controller_resume96c64(const mapper_bus *bus,U receiver,U return_pc,U ttbr,U daif,
    cache_control_invoke invoke,void *opaque,cache_control_result *out)
{return cc_run(bus,NULL,receiver,return_pc,ttbr,daif,invoke,opaque,out,2);}
