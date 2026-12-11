#include "mmu_runtime_cache_controller.h"
#include <stdlib.h>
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
static void cc_action(Control*c,unsigned kind,U pc,U operand)
{
    U value=0;if(!c->bus->action||!c->bus->action(c->bus->opaque,kind,pc,operand,&value))cc_halt(c,3,pc,operand,0);
    c->out->actions++;
    if(kind==MAPPER_DAIFSET)c->daif|=operand<<6;
    if(kind==MAPPER_DAIFCLR)c->daif&=~(operand<<6);
}
static U cc_call(Control*c,U pc,U target,U a,U b,U d,U e,U mask,U ret)
{
    cache_control_call call={pc,target,{a,b,d,e},mask,ret};cache_control_callee result={0};
    c->out->pending=call;c->out->calls++;
    /* These two observed slots are single MRS/RET methods. Their private
     * architectural input has not been admitted; retain the actual MRS and
     * raw instruction, rather than treating it as a successful method. */
    if(target==0x96ec4)cc_halt(c,3,0x96ec4,UINT64_C(0xd53ff4c0),8);
    if(target==0x970b0)cc_halt(c,3,0x970b0,UINT64_C(0xd53df700),8);
    if(target==0x96ed0)return 0; /* actual96ED0 B A51D0; MOV W0,WZR; RET */
    if(!c->invoke||!c->invoke(c->opaque,&call,&result)||!result.returned||result.status)
        cc_halt(c,result.status?result.status:4,result.stop?result.stop:target,result.missing,result.width);
    return result.value;
}
static U cc_virtual(Control*c,U object,U vptr_pc,U slot_pc,U call_pc,U slot,U a1,U mask,U ret)
{U table=cc_read(c,vptr_pc,object,8),method=cc_read(c,slot_pc,table+slot,8);return cc_call(c,call_pc,method,object,a1,0,0,mask,ret);}
static U cc_clock(Control*c,U vptr_pc,U call_pc)
{U table=cc_read(c,vptr_pc,0xd9d08,8),method=cc_read(c,0xa50d8,table+24,8);return cc_call(c,call_pc,method,0xd9d08,0,0,0,1,call_pc+4);}
static unsigned cc_disable(Control*c)
{
    U old=c->daif;cc_action(c,MAPPER_DAIFSET,0x94670,2);
    if(!(old&128)&&(cc_read(c,0x94684,0xb0380,1)&4)&&cc_read(c,0x94690,0x50ab18,8)){
        (void)cc_clock(c,0x946a0,0x946a4);cc_halt(c,4,0x946ac,0xa52d0,0);
    }return !(old&128);
}
static void cc_restore(Control*c,unsigned enabled)
{
    if(!enabled)return;
    if((cc_read(c,0x946dc,0xb0380,1)&4)&&cc_read(c,0x946e8,0x50ab18,8)){
        (void)cc_clock(c,0x946f8,0x946fc);cc_halt(c,4,0x94700,0xa57ec,0);
    }cc_action(c,MAPPER_DAIFCLR,0x94708,2);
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
            else cc_halt(c,4,0x96c48,command,0);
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
