#include "mmu_runtime_isr_manager.h"
#include "mmu_runtime_environment_hooks.h"
#include <stdlib.h>
static _Thread_local mapper_word isr_manager_heap_pc;
#define runtime_heap_reference isr_manager_retained_heap_internal
#define read(address,width) read((isr_manager_heap_pc=pc,(address)),width)
#define write(address,low,high,width) write((isr_manager_heap_pc=pc,(address)),low,high,width)
#include "mmu_runtime_heap.c"
#undef write
#undef read
#undef runtime_heap_reference

typedef struct {
    const mapper_bus *bus;isr_manager_result *out;Heap heap;
    service_table_invoke_fn invoke;void *opaque;U return_pc;jmp_buf escape;
} ISRManager;
static _Thread_local ISRManager *isr_manager_active;
static void im_stop(ISRManager*s,unsigned status,U pc,U missing,U width)
{s->out->status=status;s->out->stop=pc;s->out->missing=missing;s->out->width=width;longjmp(s->escape,1);}
static U im_read(ISRManager*s,U pc,U address,unsigned width)
{
    U value=0;
    if(!s->bus||!s->bus->read||!s->bus->read(s->bus->opaque,pc,address,width,&value))im_stop(s,1,pc,address,width);
    s->out->reads++;return width<8?value&((UINT64_C(1)<<(width*8))-1):value;
}
static void im_write(ISRManager*s,U pc,U address,unsigned width,U value)
{
    if(width<8)value&=(UINT64_C(1)<<(width*8))-1;
    if(!s->bus||!s->bus->write||!s->bus->write(s->bus->opaque,pc,address,width,value))im_stop(s,2,pc,address,width);
    s->out->writes++;
}
static void im_action(ISRManager*s,unsigned kind,U pc,U operand)
{
    U value=0;
    if(!s->bus->action||!s->bus->action(s->bus->opaque,kind,pc,operand,&value))im_stop(s,3,pc,operand,0);
    s->out->actions++;
}
static U im_take(ISRManager*s,U lock)
{
    U owner=im_read(s,0x9bae4,0xd9e28,8),bits=im_read(s,0x9bae8,lock,8)&3;
    if(im_read(s,0x9baf8,lock,8)==bits){im_write(s,0x9baf8,lock,8,owner|bits);return 0;}
    if((im_read(s,0x9bb08,lock,8)&~UINT64_C(3))==owner)return 0x20002;
    im_stop(s,4,0xa5ae0,lock,8);return 0;
}
static void im_drop(ISRManager*s,U lock,U token)
{
    if((uint32_t)token)return;
    U bits=im_read(s,0x9b964,lock,8)&2,owner=im_read(s,0x9b96c,0xd9e28,8);
    if(im_read(s,0x9b97c,lock,8)!=(owner|bits))im_stop(s,4,0x9b98c,0xa5954,0);
    im_write(s,0x9b97c,lock,8,bits);
}
static int im_backed(U address,unsigned width){(void)address;(void)width;return 1;}
static U im_heap_read(U address,unsigned width)
{return im_read(isr_manager_active,isr_manager_heap_pc,address,width);}
static void im_heap_write(U address,U low,U high,unsigned width)
{
    for(unsigned i=0;i<width;i+=8){unsigned n=width-i;if(n>8)n=8;
        im_write(isr_manager_active,isr_manager_heap_pc,address+i,n,i?high:low);}
}
static int im_invoke(void*opaque,const service_table_call*c,service_table_callee_result*r)
{
    ISRManager*s=opaque;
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
    s->out->pending=*c;
    return s->invoke?s->invoke(s->opaque,c,r):0;
}
static U im_external(ISRManager*s,U pc,U target,U a,U b,U ret)
{
    service_table_call c={.pc=pc,.target=target,.arguments={a,b},.defined_argument_mask=3,.return_pc=ret};
    service_table_callee_result r={.stop=target,.daif=s->out->daif,.status=4};
    if(!im_invoke(s,&c,&r)||r.status||!r.returned){s->out->daif=r.daif;im_stop(s,r.status?r.status:4,r.stop,r.missing,r.width);}
    s->out->daif=r.daif;memset(&s->out->pending,0,sizeof(s->out->pending));return r.value;
}
static void im_zero64(ISRManager*s,U pc,U p)
{for(unsigned i=0;i<64;i+=8)im_write(s,pc+4*(i/16),p+i,8,0);}
static void im_zero(ISRManager*s,U p,U n)
{
    /* The actual ISR calloc is0xAC20. Short-size dispatch is not guessed. */
    if(n<64)im_stop(s,4,0x935b4,n,0);
    U first=n<1024?0x93648:0x93560,loop=n<1024?0x93670:0x93588,tail=n<1024?0x93690:0x9359c;
    im_zero64(s,first,p);U q=(p+64)&~UINT64_C(63),end=p+n,remaining=end-(q+64);
    if(end>q+64)for(;;){
        if(n<1024)im_zero64(s,loop,q);else im_action(s,ISR_MANAGER_DC_ZVA,loop,q);
        q+=64;U before=remaining;remaining-=64;if(before<=64)break;
    }
    q+=remaining;im_zero64(s,tail,q);
}
static U im_calloc(ISRManager*s,U count,U stride)
{
    U heap=im_read(s,0x93c08,0x50a408,8),value=0;
    if(heap){
        U token=im_take(s,0x50a418);
        if(!stride||count<=UINT64_MAX/stride){
            U bytes=count*stride;heap=im_read(s,0x93c38,0x50a408,8);
            s->out->heap.heap=heap;s->out->heap.allocation_size=bytes;
            value=allocate(&s->heap,heap,bytes);
            if(value)im_zero(s,value,bytes);
        }
        im_drop(s,0x50a418,token);
    }
    if(!value)value=im_external(s,0x93ca4,0x9f688,count,stride,0x2772c);
    s->out->allocations++;s->out->heap.allocation=value;return value;
}
static U im_object_callee(ISRManager*s,const object_registry_result*r)
{
    s->out->reads+=r->reads;s->out->writes+=r->writes;s->out->actions+=r->actions;
    s->out->allocations+=r->allocations;s->out->daif=r->daif;
    if(r->status||!r->returned){
        if(r->pending.target)s->out->pending=r->pending;
        im_stop(s,r->status?r->status:4,r->stop,r->missing,r->width);
    }
    return r->value;
}
/* Compiler-unrolled8-class memory schedule in276E0. These are original
 * instruction PCs, not target writes. The algorithm repeats this schedule
 * for each8-class block and each supplied hardware unit. */
typedef struct {U load,id[6],link[6],head,zero;unsigned order;} ISRClassPC;
static const ISRClassPC class_pc[8]={
 {0x27770,{0x2777c,0x27790,0x277a4,0x277b8,0x277d0,0x277e8},{0x27784,0x27798,0x277ac,0x277c0,0x277d8,0x277f8},0x277e0,0x277f0,0},
 {0x2780c,{0x27814,0x27828,0x2783c,0x27850,0x27868,0x27878},{0x2781c,0x27830,0x27844,0x27858,0x27870,0x27880},0x27894,0x2788c,1},
 {0x278a4,{0x278ac,0x278c0,0x278d4,0x278e8,0x27900,0x27910},{0x278b4,0x278c8,0x278dc,0x278f0,0x27908,0x27918},0x2792c,0x27924,1},
 {0x2793c,{0x27944,0x27958,0x2796c,0x27980,0x27998,0x279a8},{0x2794c,0x27960,0x27974,0x27988,0x279a0,0x279b0},0x279c4,0x279bc,1},
 {0x279d4,{0x279dc,0x279f0,0x27a04,0x27a18,0x27a30,0x27a40},{0x279e4,0x279f8,0x27a0c,0x27a20,0x27a38,0x27a48},0x27a5c,0x27a54,1},
 {0x27a6c,{0x27a74,0x27a88,0x27a9c,0x27ab0,0x27ac8,0x27ad8},{0x27a7c,0x27a90,0x27aa4,0x27ab8,0x27ad0,0x27ae0},0x27af4,0x27aec,1},
 {0x27b04,{0x27b0c,0x27b20,0x27b34,0x27b48,0x27b60,0x27b70},{0x27b14,0x27b28,0x27b3c,0x27b50,0x27b68,0x27b78},0x27b90,0x27b84,1},
 {0x27ba0,{0x27ba8,0x27bbc,0x27bd0,0x27be4,0x27bfc,0x27c0c},{0x27bb0,0x27bc4,0x27bd8,0x27bec,0x27c04,0x27c14},0x27c20,0x27c24,2}
};
static void im_classes(ISRManager*s,U storage,uint32_t count)
{
    if((int32_t)count<1)return;
    for(U unit=0;unit<count;unit++){
        U base=storage+unit*0x2b08;im_write(s,0x2775c,base+0x2b00,8,0);
        for(unsigned group=0;group<32;group++){
            const ISRClassPC*p=&class_pc[group&7];U node=base+(U)group*0x158;
            U previous=im_read(s,p->load,node+0x120,8);
            uint32_t identifier=((uint32_t)unit&255)<<16|group<<8;
            for(unsigned i=0;i<5;i++){
                im_write(s,p->id[i],node+0x30*i,4,identifier|(i+1));
                im_write(s,p->link[i],node+0x30*i+8,8,previous);previous=node+0x30*i;
            }
            if(!p->order)im_write(s,p->head,node+0x120,8,node+0xf0);
            im_write(s,p->id[5],node+0xf0,4,identifier|6);
            if(!p->order)im_write(s,p->zero,node+0x128,8,0);
            im_write(s,p->link[5],node+0xf8,8,previous);
            if(p->order==1)im_write(s,p->zero,node+0x128,8,0);
            if(p->order)im_write(s,p->head,node+0x120,8,node+0xf0);
            if(p->order==2)im_write(s,p->zero,node+0x128,8,0);
            s->out->classes++;s->out->nodes+=6;
        }
    }
}
static U im_construct(ISRManager*s,U object,U name,U config,uint32_t count)
{
    object_registry_result base;U arguments[4]={object,name,config,0};
    (void)runtime_object_registry_reference(s->bus,0x323c4,arguments,0x276fc,s->out->daif,1,im_invoke,s,&base);
    object=im_object_callee(s,&base);s->out->object=object;
    im_write(s,0x27704,object+0x40,4,count);
    U existing=im_read(s,0x27708,0x5085d8,8);im_write(s,0x27710,object,8,0xd4a48);
    if(existing)im_stop(s,4,0x27cb4,0x291a4,0);
    im_write(s,0x27720,0x5085d8,8,object);im_write(s,0x27724,object+0x40,4,count);
    U extended=(U)(int64_t)(int32_t)count,storage=im_calloc(s,extended,0x2b08);
    im_write(s,0x2772c,object+0x48,8,storage);s->out->storage=storage;s->out->units=count;
    if(!storage)im_stop(s,4,0x27c7c,0x291a4,0);
    im_classes(s,storage,count);return object;
}
int runtime_isr_manager_reference(const mapper_bus*bus,U entry,const U arguments[4],U ret,U daif,unsigned profile,
    service_table_invoke_fn invoke,void*opaque,isr_manager_result*out)
{
    if(!out)return 4;
    memset(out,0,sizeof(*out));out->daif=daif;
    ISRManager*s=calloc(1,sizeof(*s));if(!s){out->status=4;out->stop=entry;return 4;}
    *s=(ISRManager){.bus=bus,.out=out,.invoke=invoke,.opaque=opaque,.return_pc=ret};
    s->heap=(Heap){.read=im_heap_read,.write=im_heap_write,.backed=im_backed,.out=&out->heap};
    ISRManager*previous=isr_manager_active;isr_manager_active=s;
    if(!setjmp(s->escape)){
        int error=setjmp(s->heap.escape);
        if(error)im_stop(s,error==100?1:4,out->heap.stop,out->heap.missing,out->heap.missing_size);
        if(!bus||!arguments||profile!=ISR_MANAGER_SERIALIZED_SINGLE_PE)im_stop(s,4,entry,profile,0);
        U object=arguments[0],name=arguments[1],config=arguments[2];uint32_t count=(uint32_t)arguments[3];
        if(entry==0x7cac){
            config=arguments[0];out->config=config;object_registry_result allocation;
            (void)runtime_object_registry_allocate(bus,0x940b4,0x60,0x7cb4,out->daif,1,&allocation);
            object=im_object_callee(s,&allocation);name=0xb470d;count=4;
        }else if(entry==0x8acc)count=4;
        else if(entry!=0x276e0)im_stop(s,4,entry,entry,0);
        out->config=config;object=im_construct(s,object,name,config,count);
        if(entry!=0x276e0)im_write(s,0x8ae8,object,8,0xd4248);
        if(entry==0x7cac)im_write(s,0x7cc4,config+0x108,8,object);
        out->value=object;out->stop=entry==0x7cac?0x7cc8:s->return_pc;out->returned=1;
    }
    isr_manager_active=previous;free(s);return(int)out->status;
}
