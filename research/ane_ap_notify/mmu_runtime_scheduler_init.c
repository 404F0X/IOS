#include "mmu_runtime_scheduler_init.h"
#include <string.h>
#include <stdlib.h>
#include <setjmp.h>

/* Reuse the checked allocator. Its callbacks omit PC; pass the existing
 * get/put PC through TLS at the call expression, without changing heap.c.
 * Actual Bus reads/writes perform backing validation, so no probe read is
 * inserted before a real load or store. */
static _Thread_local mapper_word scheduler_heap_pc;
#define runtime_heap_reference scheduler_retained_heap_prefix_internal
#define read(address,width) read((scheduler_heap_pc=pc,(address)),width)
#define write(address,low,high,width) write((scheduler_heap_pc=pc,(address)),low,high,width)
#include "mmu_runtime_heap.c"
#undef write
#undef read
#undef runtime_heap_reference

static int scheduler_write(const mapper_bus *bus,scheduler_init_result *out,
    mapper_word pc,mapper_word address,unsigned width,mapper_word value)
{
    if(!bus||!bus->write||!bus->write(bus->opaque,pc,address,width,value)){
        out->status=2;out->stop=pc;out->missing=address;out->width=width;
        return 0;
    }
    out->writes++;return 1;
}

int runtime_scheduler_init(const mapper_bus *bus,mapper_word flags,
    mapper_word interval,mapper_word return_pc,cache_control_invoke invoke,
    void *opaque,scheduler_init_result *out)
{
    memset(out,0,sizeof(*out));out->value=flags;
    (void)invoke;(void)opaque;
#define STORE(pc,address,width,value) \
    do {if(!scheduler_write(bus,out,pc,address,width,value))return out->status;} while(0)
    /* Native X8=50AC29; these first two zero stores are observable even
     * though9C45C/460 later install the callback addresses in the same slots. */
    STORE(0x9c41c,0x50ac68,8,0);
    STORE(0x9c420,0x50ac78,8,0);
    STORE(0x9c424,0x50ac29,1,0);
    STORE(0x9c428,0x50ac2a,1,0);
    STORE(0x9c42c,0x50ac2b,1,1);
    /* When W0.bit0=0,9C468/46C construct equal start/end addresses4B8000.
     * The9C478 comparison immediately takes9C47C to9C434: no descriptors
     * exist in this image and9C490's thread-factory call is not executed. */
    STORE(0x9c440,0x50ac38,4,(uint32_t)interval);
    STORE(0x9c45c,0x50ac68,8,0x9c49c);
    STORE(0x9c460,0x50ac78,8,0x9c4b0);
#undef STORE
    out->stop=return_pc;out->returned=1;return 0;
}

/* Same target ready-list/spinlock algorithms as mmu_runtime_thread and the
 * bootstrap_scheduler insertion/removal invariant, expressed as current Bus
 * operations so original PC, order and strict memory failures survive. */
typedef mapper_word SU;
typedef struct {
    const mapper_bus *bus;scheduler_priority_result *result;
    cache_control_invoke invoke;void *opaque;jmp_buf escape;SU daif;Heap allocator;
} Priority;
static _Thread_local Priority *scheduler_heap_active;
static void priority_halt(Priority *p,unsigned status,SU pc,SU address,SU width)
{
    scheduler_init_result *r=&p->result->core;
    r->status=status;r->stop=pc;r->missing=address;r->width=width;
    longjmp(p->escape,1);
}
static SU priority_read(Priority *p,SU pc,SU address,unsigned width)
{
    SU value=0;
    if(!p->bus||!p->bus->read||!p->bus->read(p->bus->opaque,pc,address,width,&value))
        priority_halt(p,1,pc,address,width);
    p->result->core.reads++;
    return width<8?value&((UINT64_C(1)<<(width*8))-1):value;
}
static void priority_write(Priority *p,SU pc,SU address,unsigned width,SU value)
{
    if(width<8)value&=(UINT64_C(1)<<(width*8))-1;
    if(!scheduler_write(p->bus,&p->result->core,pc,address,width,value))longjmp(p->escape,1);
}
static SU priority_action(Priority *p,unsigned kind,SU pc,SU operand)
{
    SU value=0;
    if(!p->bus||!p->bus->action||!p->bus->action(p->bus->opaque,kind,pc,operand,&value))
        priority_halt(p,3,pc,operand,kind==MAPPER_MRS?8:0);
    p->result->core.actions++;
    if(kind==MAPPER_MRS&&(operand==UINT64_C(0xd53b4228)||operand==UINT64_C(0xd53b4237)))p->daif=value;
    if(kind==MAPPER_DAIFSET)p->daif|=operand<<6;
    if(kind==MAPPER_DAIFCLR)p->daif&=~(operand<<6);
    return value;
}
static SU priority_callee(Priority *p,SU pc,SU target,SU a,SU mask,SU return_pc)
{
    cache_control_call call={pc,target,{a,0,0,0},mask,return_pc};cache_control_callee result={0};
    p->result->core.calls++;
    if(!p->invoke||!p->invoke(p->opaque,&call,&result)||!result.returned||result.status)
        priority_halt(p,result.status?result.status:4,result.stop?result.stop:pc,
            result.missing?result.missing:target,result.width);
    return result.value;
}
static unsigned priority_disable(Priority *p)
{
    SU old=priority_action(p,MAPPER_MRS,0x9466c,UINT64_C(0xd53b4228));
    priority_action(p,MAPPER_DAIFSET,0x94670,2);
    if(!(old&128)&&(priority_read(p,0x94684,0xb0380,1)&4)&&priority_read(p,0x94690,0x50ab18,8)){
        (void)priority_read(p,0x946a0,0xd9d08,8);
        (void)priority_callee(p,0x946a4,0xa50d8,0xd9d08,1,0x946a8);
        (void)priority_read(p,0x946a8,0x50ab18,8);
        priority_halt(p,4,0x946ac,0xa52d0,0);
    }
    return !(old&128);
}
static void priority_restore(Priority *p,unsigned enabled)
{
    if(!enabled)return;
    if((priority_read(p,0x946dc,0xb0380,1)&4)&&priority_read(p,0x946e8,0x50ab18,8)){
        (void)priority_read(p,0x946f8,0xd9d08,8);
        (void)priority_callee(p,0x946fc,0xa50d8,0xd9d08,1,0x94700);
        priority_halt(p,4,0x94700,0xa57ec,0);
    }
    priority_action(p,MAPPER_DAIFCLR,0x94708,2);
}
static unsigned priority_lock(Priority *p)
{
    unsigned enabled=priority_disable(p);
    if(priority_read(p,0x968b8,0x50ac34,4))return 0x20002;
    priority_write(p,0x968d4,0x50ac34,4,enabled+1);return 0;
}
static void priority_unlock(Priority *p,unsigned status)
{
    if(status)return;
    unsigned token=(uint32_t)priority_read(p,0x968e0,0x50ac34,4)-1;
    priority_write(p,0x968ec,0x50ac34,4,0);priority_restore(p,token);
}
static unsigned priority_effective(Priority *p,SU thread)
{
    unsigned value=(unsigned)priority_read(p,0x9b9e8,thread+0x29,1);SU cursor=0xd9e08;
    for(;;){
        SU node=priority_read(p,0x9b9f8,cursor,8);if(!node)break;
        SU owner=priority_read(p,0x9ba00,node+0x18,8);
        owner=priority_read(p,0x9ba04,owner,8)&~UINT64_C(3);
        if(owner==thread){unsigned inherited=(unsigned)priority_read(p,0x9ba1c,node+0x28,1);
            if(inherited>value)value=inherited;}
        cursor=node;
    }
    priority_write(p,0x9ba34,thread+0x28,1,value);return value;
}
static void priority_remove(Priority *p,SU thread,unsigned priority)
{
    SU next=priority_read(p,0x9ba40,thread,8),previous=priority_read(p,0x9ba40,thread+8,8);
    SU head=0x50a5b8+(SU)priority*16;
    if(next){priority_write(p,0x9ba50,next+8,8,previous);previous=priority_read(p,0x9ba54,thread+8,8);}
    else priority_write(p,0x9ba68,head+8,8,previous);
    priority_write(p,0x9ba6c,previous,8,next);
    if(!priority_read(p,0x9ba74,head,8)){
        SU mask=priority_read(p,0x9ba80,0x50a5a8,8);
        priority_write(p,0x9ba90,0x50a5a8,8,mask&~(UINT64_C(1)<<(priority&63)));
    }
    uint32_t count=(uint32_t)priority_read(p,0x9ba98,0x50a5b0,4);
    priority_write(p,0x9baa0,0x50a5b0,4,count-1u);
}
static void priority_insert(Priority *p,SU thread,unsigned priority)
{
    SU head=0x50a5b8+(SU)priority*16,tail=priority_read(p,0x9b67c,head+8,8);
    priority_write(p,0x9b684,thread,8,0);priority_write(p,0x9b684,thread+8,8,tail);
    priority_write(p,0x9b688,tail,8,thread);priority_write(p,0x9b68c,head+8,8,thread);
    SU mask=priority_read(p,0x9b694,0x50a5a8,8);
    priority_write(p,0x9b69c,0x50a5a8,8,mask|(UINT64_C(1)<<(priority&63)));
    uint32_t count=(uint32_t)priority_read(p,0x9b6a4,0x50a5b0,4);
    priority_write(p,0x9b6ac,0x50a5b0,4,count+1u);
}
static SU priority_reschedule(Priority *p)
{
    (void)priority_action(p,MAPPER_MRS,0x9b6d8,UINT64_C(0xd53b4237));
    unsigned enabled=priority_disable(p),locked=priority_lock(p);
    SU current=priority_read(p,0x9b6ec,0xd9e28,8);
    if(current!=4)priority_halt(p,4,0x9b6fc,0x94754,0);
    /* Actual9B7C8 ->A57A8 ->9B6B4 uses W20 for the lock token. */
    priority_unlock(p,locked);priority_restore(p,enabled);return enabled;
}
int runtime_scheduler_priority(const mapper_bus *bus,SU thread,SU new_priority,
    SU return_pc,SU daif,cache_control_invoke invoke,void *opaque,scheduler_priority_result *out)
{
    memset(out,0,sizeof(*out));out->new_priority=(uint32_t)new_priority;
    Priority *p=calloc(1,sizeof(*p));if(!p){out->core.status=4;return 4;}
    p->bus=bus;p->result=out;p->invoke=invoke;p->opaque=opaque;p->daif=daif;
    if(!setjmp(p->escape)){
        SU current=priority_read(p,0x9c15c,0xd9e28,8),subject=thread?thread:current;
        out->thread=subject;
        unsigned old=(unsigned)priority_read(p,0x9bf98,subject+0x29,1);
        out->old_priority=old;out->core.value=old!=(uint32_t)new_priority;
        if(out->core.value){
            unsigned locked=priority_lock(p);
            unsigned previous=(unsigned)priority_read(p,0x9bfb0,subject+0x28,1);
            priority_write(p,0x9bfb8,subject+0x29,1,(uint32_t)new_priority);
            unsigned effective=priority_effective(p,subject);out->effective_priority=effective;
            unsigned state=(unsigned)priority_read(p,0x9bfc0,subject+0x2a,1);
            if(!state){priority_remove(p,subject,previous);priority_insert(p,subject,effective);
                state=(unsigned)priority_read(p,0x9bfe4,subject+0x2a,1);}
            if(state==3)(void)priority_callee(p,0x9bff4,0x9b030,subject,1,0x9bff8);
            priority_unlock(p,locked);out->core.value=priority_reschedule(p);
        }
        out->core.stop=return_pc;out->core.returned=1;
    }
    out->daif=p->daif;free(p);return out->core.status;
}

static int scheduler_heap_backed(U address,unsigned width)
{(void)address;(void)width;return 1; /* Real Bus operation below validates backing. */}
static U scheduler_heap_read(U address,unsigned width)
{return priority_read(scheduler_heap_active,scheduler_heap_pc,address,width);}
static void scheduler_heap_write(U address,U low,U high,unsigned width)
{
    for(unsigned j=0;j<width;j+=8){unsigned n=width-j;if(n>8)n=8;
        priority_write(scheduler_heap_active,scheduler_heap_pc,address+j,n,j?high:low);}
}
static SU scheduler_malloc256(Priority *p,scheduler_pool_result *out)
{
    Heap *h=&p->allocator;int error=setjmp(h->escape);
    if(error)priority_halt(p,error==100?1:4,out->heap.stop,out->heap.missing,out->heap.missing_size);
    U guard=get(h,0xd9cb0,8,0x9f328),token=take_lock(h,0x50ac70);
    U heap=get(h,0x50ae20,8,0x9f33c);
    if(!heap)priority_halt(p,4,0x9f388,0x9f300,0);
    if(get(h,0xd9cb0,8,0x9f360)!=guard)priority_halt(p,4,0x9f428,0xd9cb0,8);
    heap=get(h,0x50ae20,8,0x9f4bc);out->heap.heap=heap;out->heap.allocation_size=256;
    U block=allocate(h,heap,256);drop_lock(h,0x50ac70,token);
    out->heap.allocation=block;out->allocations++;return block;
}
int runtime_scheduler_pool_reserve(const mapper_bus *bus,SU units,SU multiplier,
    SU return_pc,SU daif,cache_control_invoke invoke,void *opaque,scheduler_pool_result *out)
{
    memset(out,0,sizeof(*out));out->requested=(uint32_t)((uint32_t)units*(uint32_t)multiplier);
    Priority *p=calloc(1,sizeof(*p));if(!p){out->scheduler.core.status=4;return 4;}
    p->bus=bus;p->result=&out->scheduler;p->invoke=invoke;p->opaque=opaque;p->daif=daif;
    p->allocator.read=scheduler_heap_read;p->allocator.write=scheduler_heap_write;
    p->allocator.backed=scheduler_heap_backed;p->allocator.out=&out->heap;
    Priority *previous=scheduler_heap_active;scheduler_heap_active=p;
    if(!setjmp(p->escape)){
        unsigned token=priority_lock(p);SU value=0;unsigned first=1;
        for(;;){
            uint32_t available=(uint32_t)priority_read(p,0x9a8b8,0x50a59c,4);
            if(first){out->initial_available=available;first=0;}out->final_available=available;
            if(available>=out->requested)break;
            /* A5654 restores9A890's saved original W19 token. */
            priority_unlock(p,token);SU block=scheduler_malloc256(p,out);
            if(block){
                for(unsigned offset=0;offset<0xe0;offset+=0x20)
                    priority_write(p,0x9a8f0,block+offset+8,8,block+offset+0x20);
                unsigned inner=priority_lock(p);
                SU head=priority_read(p,0x9a8fc,0x50a590,8);
                priority_write(p,0x9a900,0x50a590,8,block);
                priority_write(p,0x9a904,block+0xe8,8,head);
                uint32_t total=(uint32_t)priority_read(p,0x9a908,0x50a598,4);
                priority_write(p,0x9a910,0x50a598,4,total+8u);
                available=(uint32_t)priority_read(p,0x9a914,0x50a59c,4);
                priority_write(p,0x9a91c,0x50a59c,4,available+8u);
                out->final_available=(uint32_t)(available+8u);
                priority_unlock(p,inner);value=0;
            }else value=UINT32_C(0x80000005);
            (void)priority_lock(p);
            if(!block)break;
        }
        priority_unlock(p,token);out->scheduler.core.value=value;
        out->scheduler.core.stop=return_pc;out->scheduler.core.returned=1;
    }
    out->scheduler.daif=p->daif;scheduler_heap_active=previous;free(p);
    return out->scheduler.core.status;
}
