#include "mmu_runtime_environment_pools.h"
#include "mmu_runtime_sync.h"
#include <setjmp.h>
#include <stdlib.h>
#include <string.h>
/* Keep the existing thread factory's algorithms and original access PCs.
 * Its heap callbacks have no PC argument; TLS carries the get/put site only.
 * The supplied Bus still decides every access and architecture operation. */
static _Thread_local mapper_word environment_thread_pc;
#define runtime_thread_reference environment_retained_thread_reference
#define runtime_thread_factory_reference environment_retained_thread_factory
#define runtime_thread_factory_with_architecture environment_retained_thread_factory_arch
#define runtime_thread_control_reference environment_retained_thread_control
#define runtime_thread_registry_reserve environment_retained_thread_reserve
#define runtime_thread_accounting_resume94644 environment_retained_thread_accounting
#define runtime_thread_irq_accounting_resume94644 environment_retained_thread_irq_accounting
#define runtime_thread_request_resume94644 environment_retained_thread_request
#define thread_unused_retained_heap_prefix environment_retained_thread_heap
#define EP_READ_SELECT(_1,_2,_3,_4,_5,NAME,...) NAME
#define EP_READ2(a,b) read((environment_thread_pc=pc,(a)),b)
#define EP_READ4(a,b,c,d) read(a,b,c,d)
#define EP_READ5(a,b,c,d,e) read(a,b,c,d,e)
#define read(...) EP_READ_SELECT(__VA_ARGS__,EP_READ5,EP_READ4,EP_READ3,EP_READ2,EP_READ1)(__VA_ARGS__)
#define EP_WRITE_SELECT(_1,_2,_3,_4,_5,NAME,...) NAME
#define EP_WRITE4(a,b,c,d) write((environment_thread_pc=pc,(a)),b,c,d)
#define EP_WRITE5(a,b,c,d,e) write(a,b,c,d,e)
#define write(...) EP_WRITE_SELECT(__VA_ARGS__,EP_WRITE5,EP_WRITE4,EP_WRITE3,EP_WRITE2,EP_WRITE1)(__VA_ARGS__)
#include "mmu_runtime_thread.c"
#undef write
#undef read
#undef EP_WRITE5
#undef EP_WRITE4
#undef EP_WRITE_SELECT
#undef EP_READ5
#undef EP_READ4
#undef EP_READ2
#undef EP_READ_SELECT
#undef thread_unused_retained_heap_prefix
#undef runtime_thread_request_resume94644
#undef runtime_thread_irq_accounting_resume94644
#undef runtime_thread_accounting_resume94644
#undef runtime_thread_registry_reserve
#undef runtime_thread_control_reference
#undef runtime_thread_factory_with_architecture
#undef runtime_thread_factory_reference
#undef runtime_thread_reference
typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;environment_pool_result *out;
    service_table_invoke_fn invoke;void *opaque;unsigned profile;jmp_buf escape;
    void *factory_storage;
} Pools;
static _Thread_local Pools *environment_active;
static _Thread_local U environment_thread_unlock_address;
static void ep_stop(Pools*s,unsigned status,U pc,U missing,U width)
{s->out->status=status;s->out->stop=pc;s->out->missing=missing;s->out->width=width;longjmp(s->escape,1);}
static U ep_read(Pools*s,U pc,U address,unsigned width)
{
    U v=0;
    if(!s->bus||!s->bus->read||!s->bus->read(s->bus->opaque,pc,address,width,&v))ep_stop(s,1,pc,address,width);
    s->out->reads++;return width<8?v&((UINT64_C(1)<<(width*8))-1):v;
}
static void ep_write(Pools*s,U pc,U address,unsigned width,U v)
{
    if(width<8)v&=(UINT64_C(1)<<(width*8))-1;
    if(!s->bus||!s->bus->write||!s->bus->write(s->bus->opaque,pc,address,width,v))ep_stop(s,2,pc,address,width);
    s->out->writes++;
}
static U ep_action(Pools*s,unsigned kind,U pc,U operand)
{
    U v=0;
    if(!s->bus||!s->bus->action||!s->bus->action(s->bus->opaque,kind,pc,operand,&v))ep_stop(s,3,pc,operand,0);
    s->out->actions++;return v;
}
static U ep_call(Pools*s,U pc,U target,const U a[4],unsigned mask,U ret)
{
    service_table_call*c=&s->out->pending;memset(c,0,sizeof(*c));
    c->pc=pc;c->target=target;c->return_pc=ret;c->defined_argument_mask=mask;
    memcpy(c->arguments,a,4*sizeof(U));
    service_table_callee_result r={.stop=target,.daif=s->out->daif,.status=4};
    if(!s->invoke||!s->invoke(s->opaque,c,&r)||!r.returned||r.status){
        s->out->daif=r.daif;ep_stop(s,r.status?r.status:4,r.stop,r.missing,r.width);}
    s->out->daif=r.daif;memset(c,0,sizeof(*c));return r.value;
}
static U ep_allocate(Pools*s,U entry,U n,U ret)
{
    object_registry_result r;
    (void)runtime_object_registry_allocate(s->bus,entry,n,ret,s->out->daif,s->profile,&r);
    s->out->reads+=r.reads;s->out->writes+=r.writes;s->out->allocations+=r.allocations;
    s->out->daif=r.daif;
    if(r.status||!r.returned)ep_stop(s,r.status?r.status:4,r.stop,r.missing,r.width);
    return r.value;
}
static U ep_named(Pools*s,const U a[4],U ret)
{
    object_registry_result r;
    (void)runtime_object_registry_reference(s->bus,0x323c4,a,ret,s->out->daif,
        s->profile,s->invoke,s->opaque,&r);
    s->out->reads+=r.reads;s->out->writes+=r.writes;s->out->allocations+=r.allocations;
    s->out->daif=r.daif;
    if(r.status||!r.returned){s->out->pending=r.pending;ep_stop(s,r.status?r.status:4,r.stop,r.missing,r.width);}
    return r.value;
}
static U ep_aligned(Pools*s,U alignment,U size,U ret)
{
    U args[4]={alignment,size};object_registry_result r;
    (void)runtime_object_registry_reference(s->bus,0x93ca8,args,ret,s->out->daif,
        s->profile,s->invoke,s->opaque,&r);
    s->out->reads+=r.reads;s->out->writes+=r.writes;s->out->allocations+=r.allocations;
    s->out->daif=r.daif;
    if(r.status||!r.returned){s->out->pending=r.pending;ep_stop(s,r.status?r.status:4,r.stop,r.missing,r.width);}
    return r.value;
}
static U ep_thread_read(U address,unsigned width)
{
    Pools*s=environment_active;U pc=environment_thread_pc,value=ep_read(s,pc,address,width);
    /* The retained heap algorithm already computes the serialized CAS
     * outcome. Preserve the original CAS read as an ordered Bus access too. */
    if(pc==0x9bae8){U observed=ep_read(s,0x9baf8,address,8);
        if(observed!=value)ep_stop(s,4,0x9bb08,address,8);}
    if(pc==0x9b964)environment_thread_unlock_address=address;
    if(pc==0x9b96c)(void)ep_read(s,0x9b97c,environment_thread_unlock_address,8);
    return value;
}
static void ep_thread_write(U address,U low,U high,unsigned width)
{
    for(unsigned i=0;i<width;i+=8){unsigned n=width-i;if(n>8)n=8;
        ep_write(environment_active,environment_thread_pc,address+i,n,i?high:low);}
}
static int ep_thread_backed(U address,unsigned width)
{(void)address;(void)width;return 1;}
static int ep_thread_action(void*opaque,unsigned kind,U pc,U operand,U*value)
{
    Pools*s=opaque;*value=ep_action(s,kind,pc,operand);
    if(kind==MAPPER_MRS&&(operand&~UINT64_C(31))==UINT64_C(0xd53b4220))s->out->daif=*value;
    if(kind==MAPPER_DAIFSET)s->out->daif|=operand<<6;
    if(kind==MAPPER_DAIFCLR)s->out->daif&=~(operand<<6);
    return 1;
}
static void ep_factory_restore_irq(AccountingResume*r,U enabled)
{
    Thread*t=&r->thread;Heap*h=&t->heap;if(!enabled)return;
    if((get(h,0xb0380,1,0x946dc)&4)&&get(h,0x50ab18,8,0x946e8)){
        U timestamp=resume_accounting_ticks(r,0x946f8,0xa50d8,0xa50dc);
        timer_accounting_services services={r,resume_accounting_read,resume_accounting_write,
            resume_accounting_ticks,resume_accounting_disable,resume_accounting_external};
        thread_timer_accounting_end_internal(&services,timestamp);resume_phase(r,0,0);
    }
    (void)thread_architecture(t,MAPPER_DAIFCLR,0x94708,2,0);t->daif&=~UINT64_C(128);
}
static U ep_factory_spin_take(AccountingResume*r,U lock)
{
    U enabled=resume_disable_irq(r);Heap*h=&r->thread.heap;
    if(get(h,lock,4,0x968b8))return 0x20002;
    put(h,lock,enabled+1,0,4,0x968d4);return 0;
}
static void ep_factory_spin_drop(AccountingResume*r,U lock,U token)
{
    if((uint32_t)token)return;
    Heap*h=&r->thread.heap;U value=get(h,lock,4,0x968e0);
    put(h,lock,0,0,4,0x968ec);ep_factory_restore_irq(r,(uint32_t)(value-1));
}
static void ep_factory_request(Pools*s,AccountingResume*r)
{
    Thread*t=&r->thread;Heap*h=&t->heap;
    U incoming=thread_architecture(t,MAPPER_MRS,0x9b6d8,UINT64_C(0xd53b4237),t->daif);
    (void)resume_disable_irq(r);U token=ep_factory_spin_take(r,0x50ac34);
    U current=get(h,0xd9e28,8,0x9b6ec);if(current==4)ep_stop(s,4,0x9b7c8,0x946c4,0);
    U el=thread_architecture(t,MAPPER_MRS,0x94754,UINT64_C(0xd5384248),0);
    if(!(el&12))ep_stop(s,4,0x94770,0xa51f4,0);
    U spsel=thread_architecture(t,MAPPER_MRS,0x94760,UINT64_C(0xd5384208),0);
    U exception=get(h,0x50ac29,1,0x9b704),el1t=!(spsel&1);
    if(el1t){current=get(h,0xd9e28,8,0x9b710);U mode=get(h,current+0x2a,1,0x9b71c);
        if(((!(incoming&128))|exception)!=1)ep_stop(s,4,0x9b814,0xa51f4,0);
        if(((((incoming>>7)&1)|exception)==1)&&mode)ep_stop(s,4,0x9b7e8,0xa51f4,0);}
    if(exception&1){put(h,0x50ac2a,1,0,1,0x9b7c0);ep_stop(s,4,0x9b7c4,0x9b7c8,0);}
    put(h,0x50ac2a,0,0,1,0x9b750);ep_factory_spin_drop(r,0x50ac34,token);
    put(h,0x50ac28,1,0,1,0x9b75c);s->out->daif=t->daif;
    if(el1t)ep_stop(s,3,0x9b764,UINT64_C(0xd4000001),0);
    ep_stop(s,4,0x9b768,0x9b660,0);
}
/* The retained factory's owned-stack algorithm, with its strict clock query
 * replaced at the real IRQ/accounting sites by the existing continuation
 * algorithms. No old live stack or counter result enters this composition. */
static U ep_thread_factory(Pools*s,const U args[6],U ret)
{
    (void)ret;
    typedef struct {AccountingResume resume;thread_accounting_result result;} Factory;
    Factory*f=calloc(1,sizeof(*f));if(!f)ep_stop(s,4,0x9b200,0,0);
    s->factory_storage=f;AccountingResume*r=&f->resume;r->out=&f->result;
    Thread*t=&r->thread;Heap*h=&t->heap;t->daif=s->out->daif;
    t->architecture=ep_thread_action;t->architecture_opaque=s;
    h->read=ep_thread_read;h->write=ep_thread_write;h->backed=ep_thread_backed;h->out=&t->scratch;
    int error=setjmp(h->escape);
    if(error){s->out->daif=t->daif;ep_stop(s,error==100?1:error==104||error==103?3:4,
        h->out->stop,error==103?UINT64_C(0xd53be028):h->out->missing,h->out->missing_size);}
    U priority=(uint32_t)args[5],value=0;
    if(((priority-63)&255)>=194){
        U thread=aligned_native(t,8,0xb0);s->out->allocations++;
        if(!thread)goto done;
        zero_native(t,thread,0xb0);U context=aligned_native(t,1,0x348);s->out->allocations++;
        put(h,thread+0x48,context,0,8,0x9b29c);
        if(!context)ep_stop(s,4,0x9b448,0xa58b8,0);
        U initial_current=get(h,0xd9e28,8,0x9b2a8),stack=args[3],size=args[4],owned=0;
        if(!size)ep_stop(s,4,0x9b2d0,initial_current,0);
        if((stack|size)&15)ep_stop(s,4,0x9b440,0x9f7ac,0);
        if(!stack){stack=aligned_native(t,16,size);s->out->allocations++;owned=2;
            if(!stack)ep_stop(s,4,0x9b440,0x9f7ac,0);}
        for(U i=0;i+8<=size;i+=8)put(h,stack+i,UINT64_C(0x4b434154534b5452),0,8,0x96868);
        put(h,thread+0x2a,0x100,0,2,0x9b334);put(h,thread+0x18,0,args[0],16,0x9b33c);
        put(h,thread+0x29,priority,0,1,0x9b340);put(h,thread+0x28,priority,0,1,0x9b344);
        put(h,thread+0x2c,0,0,1,0x9b348);put(h,thread+0x30,owned,0,4,0x9b34c);
        put(h,thread+0x38,stack,size,16,0x9b350);put(h,thread+0x70,thread+0x50,0,8,0x9b354);
        U accounting=0;
        if(get(h,0xb0380,1,0xa4a64)&2){accounting=malloc_native(t,64);s->out->allocations++;zero_native(t,accounting,64);}
        put(h,thread+0x90,0,0,8,0x9b364);context=get(h,thread+0x48,8,0x9b368);
        put(h,thread+0xa0,0,accounting,16,0x9b36c);put(h,thread+0x98,0,0,8,0x9b378);
        zero_native(t,context,0x348);put(h,context,args[2],args[1],16,0x9b384);
        put(h,context+0xe8,UINT64_C(0x7777777777777700),0,8,0x9b394);put(h,context+0x110,0x300000,0,4,0x9b39c);
        U el=thread_architecture(t,MAPPER_MRS,0x9b3a0,UINT64_C(0xd5384248),0);
        put(h,context+0x108,el==8?8:4,0,4,0x9b3bc);put(h,context+0xf8,(stack+size)&~UINT64_C(15),0x9c254,16,0x9b3c0);
        if(!get(h,0x50a5a4,1,0x9b3d0)){
            for(U offset=0;offset<0x400;offset+=16)put(h,0x50a5b8+offset,0,0x50a5b8+offset,16,0x9b610);
            put(h,0x50a5a4,1,0,1,0x9b61c);}
        U registry=take_lock(h,0x50a9c8);uint32_t capacity=(uint32_t)get(h,0x50ae18,4,0x9b3ec);
        U table=get(h,0x50ae10,8,0x9b3f0),id=0;
        while(id<capacity&&get(h,table+id*8,8,0x9b404))id++;
        if(id==capacity)ep_stop(s,4,0x9b420,0x9b170,0);
        put(h,table+id*8,thread,0,8,0x9b468);put(h,thread+0x10,id,0,8,0x9b46c);drop_lock(h,0x50a9c8,registry);
        U ready=ep_factory_spin_take(r,0x50ac34);
        if(!get(h,thread+0x2a,1,0x9b530)){
            U head=0x50a5b8+16*priority,tail=get(h,head+8,8,0x9b67c);
            put(h,thread,0,tail,16,0x9b684);put(h,tail,thread,0,8,0x9b688);put(h,head+8,thread,0,8,0x9b68c);
            put(h,0x50a5a8,get(h,0x50a5a8,8,0x9b694)|(UINT64_C(1)<<(priority&63)),0,8,0x9b69c);
            put(h,0x50a5b0,(uint32_t)get(h,0x50a5b0,4,0x9b6a4)+1,0,4,0x9b6ac);}
        if(!(get(h,0x50a9b8,1,0x9b548)&1)){
            callback_register(t,0x4372746b,0x300,0x9b824,0);put(h,0x50a9b8,1,0,1,0x9b578);}
        U previous_priority=0;
        if(initial_current!=4){U live=get(h,0xd9e28,8,0x9b5ac);
            if(live!=4&&!get(h,live+0x2a,1,0x9b5b8))previous_priority=get(h,live+0x28,1,0x9b5d4);}
        ep_factory_spin_drop(r,0x50ac34,ready);
        if(initial_current!=4&&previous_priority<priority)ep_factory_request(s,r);
        value=thread;
    }
done:
    s->out->daif=t->daif;free(f);s->factory_storage=NULL;return value;
}
static U ep_lock(Pools*s,U lock)
{
    U owner=ep_read(s,0x9bae4,0xd9e28,8),old=ep_read(s,0x9bae8,lock,8),expected=old&3;
    if(ep_read(s,0x9baf8,lock,8)==expected){ep_write(s,0x9baf8,lock,8,owner|expected);return 0;}
    if((ep_read(s,0x9bb08,lock,8)&~UINT64_C(3))==owner)return 0x20002;
    ep_stop(s,4,0xa5ae0,lock,8);return 0;
}
static void ep_unlock(Pools*s,U lock)
{
    U old=ep_read(s,0x9b964,lock,8),owner=ep_read(s,0x9b96c,0xd9e28,8),next=old&2;
    if(ep_read(s,0x9b97c,lock,8)!=(owner|next))ep_stop(s,4,0x9b98c,0xa5954,0);
    ep_write(s,0x9b97c,lock,8,next);
}
static void ep_zero64(Pools*s,U p,U pc)
{for(unsigned i=0;i<64;i+=8)ep_write(s,pc+(i/16)*4,p+i,8,0);}
/*935B4's zero branch, preserving overlapping paired tail stores. */
static void ep_zero(Pools*s,U p,U n)
{
    if(n<64){while(n>=8){ep_write(s,0x936a8,p,8,0);p+=8;n-=8;}
        while(n){ep_write(s,0x936bc,p++,1,0);n--;}return;}
    U initial=n<1024?0x93648:0x93560,loop=n<1024?0x93670:0x93588,tail=n<1024?0x93690:0x9359c;
    ep_zero64(s,p,initial);U q=(p+64)&~UINT64_C(63),end=p+n,remaining=end-(q+64);
    if(end>q+64)for(;;){if(n<1024)ep_zero64(s,q,loop);else(void)ep_action(s,10,loop,q);
        q+=64;U before=remaining;remaining-=64;if(before<=64)break;}
    q+=remaining;ep_zero64(s,q,tail);
}
static void ep_post(Pools*s,U object,U ret)
{
    runtime_sync_result r;
    (void)runtime_sync_reference(s->bus,object,ret,s->out->daif,s->profile,&r);
    s->out->reads+=r.reads;s->out->writes+=r.writes;s->out->daif=r.daif;
    if(r.status||!r.returned)ep_stop(s,r.status?r.status:4,r.stop,r.missing,r.width);
}
static void ep_snapshot(Pools*s,U queue,uint32_t*head,uint32_t*tail)
{
    for(;;){uint32_t a=(uint32_t)ep_read(s,0x99ed4,queue+0x10,4);
        uint32_t b=(uint32_t)ep_read(s,0x99ed8,queue+0x14,4);
        if(a==(uint32_t)ep_read(s,0x99edc,queue+0x10,4)){*head=a;*tail=b;return;}}
}
static U ep_occupancy(Pools*s,U q)
{
    uint32_t h,t;ep_snapshot(s,q,&h,&t);uint32_t cap=(uint32_t)ep_read(s,0x9a860,q,4);
    if(!cap)ep_stop(s,4,0x9a86c,cap,0);
    uint32_t a=t%cap,b=h%cap;return(uint32_t)(a-b+(a<b?cap:0));
}
static void ep_queue_init(Pools*s,U q,U count,U width)
{
    uint32_t cap=(uint32_t)count+1;
    ep_write(s,0x9a500,q,4,cap);ep_write(s,0x9a504,q+8,8,width);
    ep_write(s,0x9a508,q+0x14,4,0);ep_write(s,0x9a50c,q+0x10,4,0);
    U p=ep_allocate(s,0x9f4a0,(U)cap*(width+1),0x9a514);ep_write(s,0x9a514,q+0x18,8,p);
    if(!p)ep_stop(s,4,0x9a558,0xa51f4,0);
    uint32_t limit=(uint32_t)ep_read(s,0x9a51c,q,4);
    for(uint32_t i=0;i!=limit;i++){
        if(!limit)ep_stop(s,4,0x9a52c,limit,0);
        U stride=ep_read(s,0x9a534,q+8,8);ep_write(s,0x9a540,p+(i%limit)*(stride+1),1,0);}
    ep_write(s,0x9a54c,q+0x20,8,0);ep_write(s,0x9a550,q+0x28,8,0);
}
/*9A6E0: the eight-byte source lives in caller-private C storage. */
static U ep_push(Pools*s,U q,U value)
{
    for(;;){uint32_t t=(uint32_t)ep_read(s,0x9a6f4,q+0x14,4);
        uint32_t cap=(uint32_t)ep_read(s,0x9a6f8,q,4);
        if(!cap)ep_stop(s,4,0x9a700,cap,0);
        uint32_t quotient=UINT32_MAX/cap,next=t;
        if(t==UINT32_MAX)next=~(quotient*cap);
        U base=ep_read(s,0x9a714,q+0x18,8),width=ep_read(s,0x9a718,q+8,8);
        uint32_t h=(uint32_t)ep_read(s,0x9a71c,q+0x10,4),limit=h+cap;
        if((uint64_t)h+cap>UINT32_MAX)limit-=quotient*cap;
        next++;if(next==limit)return UINT32_C(0x8000000e);
        U cell=base+(U)(t%cap)*(width+1);U occupied=ep_read(s,0x9a748,cell,1);
        if(occupied&&(uint32_t)ep_read(s,0x9a750,q+0x14,4)==t)return UINT32_C(0x8000000e);
        U observed=ep_read(s,0x9a764,q+0x14,4);if((uint32_t)observed!=t)continue;
        ep_write(s,0x9a764,q+0x14,4,next);
        width=ep_read(s,0x9a770,q+8,8);if(width!=8)ep_stop(s,4,0x936d0,width,0);
        ep_write(s,0x937fc,cell+1,8,value);ep_write(s,0x9a784,cell,1,1);
        ep_post(s,q+0x20,0x9a78c);return 0;}
}
/*9A5D4: original payload reads feed the caller-private output object. */
static U ep_pop(Pools*s,U q,U*value)
{
    for(;;){uint32_t h=(uint32_t)ep_read(s,0x9a5e8,q+0x10,4);
        uint32_t cap=(uint32_t)ep_read(s,0x9a5ec,q,4);
        U base=ep_read(s,0x9a5f0,q+0x18,8),width=ep_read(s,0x9a5f4,q+8,8);
        uint32_t t=(uint32_t)ep_read(s,0x9a5f8,q+0x14,4);
        if(h==t)return UINT32_C(0x80000010);
        if(!cap)ep_stop(s,4,0x9a604,cap,0);
        U cell=base+(U)(h%cap)*(width+1),occupied=ep_read(s,0x9a614,cell,1);
        uint32_t next=h;
        if(occupied){next=h+1;if(h==UINT32_MAX)next=0-(UINT32_MAX/cap)*cap;}
        else if((uint32_t)ep_read(s,0x9a630,q+0x10,4)==h)return UINT32_C(0x80000010);
        if((uint32_t)ep_read(s,0x9a644,q+0x10,4)!=h)continue;
        ep_write(s,0x9a644,q+0x10,4,next);
        width=ep_read(s,0x9a658,q+8,8);if(width!=8)ep_stop(s,4,0x936d0,width,0);
        *value=ep_read(s,0x937f8,cell+1,8);ep_write(s,0x9a66c,cell,1,0);
        ep_post(s,q+0x28,0x9a674);return 0;}
}
static U ep_pop_blocking(Pools*s,U q,U*value)
{
    U status=ep_pop(s,q,value);if(status)ep_stop(s,4,0x9a5ac,0x9ab1c,0);
    uint32_t h,t;ep_snapshot(s,q,&h,&t);
    if(h!=t)ep_post(s,q+0x20,0x9a5c8);
    return 0;
}
static void ep_push_blocking(Pools*s,U q,U value)
{
    U status=ep_push(s,q,value);if(status)ep_stop(s,4,0x9a6b8,0x9ab1c,0);
    uint32_t h,t;ep_snapshot(s,q,&h,&t);uint32_t cap=(uint32_t)ep_read(s,0x99f18,q,4);
    if(!cap)ep_stop(s,4,0x99f24,cap,0);
    uint32_t adjusted=t;if(t==UINT32_MAX)adjusted=~((t/cap)*cap);
    uint32_t limit=h+cap;if((uint64_t)h+cap>UINT32_MAX)limit-=(UINT32_MAX/cap)*cap;
    if(adjusted+1!=limit)ep_post(s,q+0x28,0x9a6d4);
}
static void ep_base(Pools*s,const U a[4])
{
    (void)ep_named(s,a,0x343e8);ep_write(s,0x343f0,a[0]+0x40,8,0);
    ep_write(s,0x343f0,a[0]+0x48,8,0);ep_write(s,0x343f8,a[0],8,0xd4fc8);
}
static void ep_bulk(Pools*s,U o,U n,U size)
{
    U q=ep_read(s,0x34490,o+0x50,8);
    ep_write(s,0x344a0,o+0x40,8,n);ep_write(s,0x344a0,o+0x48,8,0);
    ep_queue_init(s,q,n,8);
    for(U i=0;i<n;i++){U p=ep_allocate(s,0x93ac8,size,0x344ec);
        if(!p)ep_stop(s,4,0x3452c,0x291a4,0);
        ep_zero(s,p,size);
        q=ep_read(s,0x34500,o+0x50,8);if(ep_push(s,q,p))ep_stop(s,4,0x34560,0x291a4,0);}
}
static U ep_take(Pools*s,U pool,U*out)
{
    U queue=ep_read(s,0x34664,pool+0x50,8),status=ep_pop(s,queue,out);
    if(status)return status;
    queue=ep_read(s,0x34680,pool+0x50,8);uint32_t total=(uint32_t)ep_read(s,0x34684,pool+0x40,4);
    U remaining=ep_occupancy(s,queue);uint32_t high=(uint32_t)ep_read(s,0x3468c,pool+0x4c,4),used=total-(uint32_t)remaining;
    ep_write(s,0x3469c,pool+0x4c,4,high>used?high:used);return remaining;
}
static void ep_once_queue(Pools*s)
{
    ep_queue_init(s,0x50aa80,1,8);
    U p=ep_allocate(s,0x9f4a0,8,0x9c638);ep_write(s,0x9c63c,0x50aab0,8,p);
    if(!p)ep_stop(s,4,0x9c694,0x9a564,0);
    ep_write(s,0x9c65c,0x50aab8,8,0);ep_write(s,0x9c65c,0x50aac0,8,0x9c698);
    ep_write(s,0x9c664,0x50aa50,8,0x50aa48);ep_write(s,0x9c664,0x50aa58,8,0x9dc9c);
    ep_write(s,0x9c668,0x50aa60,8,0);ep_write(s,0x9c66c,0x50aa4a,1,0xf);
    ep_write(s,0x9c674,0x50aa49,1,0);ep_write(s,0x9c678,0x50aa68,8,0);ep_write(s,0x9c67c,0x50aa48,1,1);
}
static void ep_once(Pools*s)
{
    U object=0x50a9f0;
    if(ep_read(s,0x9ff44,object,1))return;
    U token=ep_lock(s,object+8);
    if(!token||(uint32_t)token==0x20002){uint32_t n=(uint32_t)ep_read(s,0x9ff70,object+0x10,4);
        if(n!=UINT32_MAX)ep_write(s,0x9ff80,object+0x10,4,n+1);}
    if(!ep_read(s,0x9ff84,object,1)){ep_once_queue(s);ep_write(s,0x9ff94,object,1,1);}
    U owner=ep_read(s,0x9ff98,object+8,8),current=ep_read(s,0x9ffa8,0xd9e28,8);
    if((owner&~UINT64_C(3))==current){uint32_t n=(uint32_t)ep_read(s,0x9ffb8,object+0x10,4);
        if(n==UINT32_MAX)ep_unlock(s,object+8);
        else{n--;ep_write(s,0x9ffc8,object+0x10,4,n);if(!n)ep_unlock(s,object+8);}}
    (void)ep_read(s,0x9ffd4,object,1);
}
static void ep_recursive_lock(Pools*s,U object)
{
    (void)ep_lock(s,object+8);uint32_t n=(uint32_t)ep_read(s,0x9df14,object+0x10,4);
    ep_write(s,0x9df20,object+0x10,4,n+1);
}
static void ep_recursive_unlock(Pools*s,U object)
{
    uint32_t n=(uint32_t)ep_read(s,0x9df28,object+0x10,4)-1;
    ep_write(s,0x9df30,object+0x10,4,n);if(!n)ep_unlock(s,object+8);
}
static U ep_register_work(Pools*s,U worker,U callback)
{
    if(ep_read(s,0x9df5c,callback+0x18,8))return UINT32_C(0x8000000d);
    ep_recursive_lock(s,worker);ep_write(s,0x9df7c,callback+0x18,8,worker);
    if(ep_read(s,0x9df80,callback+2,1)!=0xf)ep_write(s,0x9df90,worker+0x20,1,1);
    U before=0;
    if(ep_read(s,0x9df94,worker+0x20,1)){
        U link=worker+0x30;
        for(;;){U node=ep_read(s,0x9dfa0,link,8);if(!node)break;
            U priority=ep_read(s,0x9dfa8,callback+2,1),other=ep_read(s,0x9dfac,node+2,1);
            if(priority>other){before=node;break;}link=node+0x28;}}
    if(!before){U tail=ep_read(s,0x9dfc0,worker+0x38,8);
        ep_write(s,0x9dfc8,callback+0x28,8,0);ep_write(s,0x9dfcc,callback+0x30,8,tail);
        ep_write(s,0x9dfd0,tail,8,callback);ep_write(s,0x9dfd4,worker+0x38,8,callback+0x28);
    }else{U prev=ep_read(s,0x9dfdc,before+0x30,8);ep_write(s,0x9dfe4,callback+0x30,8,prev);
        prev=ep_read(s,0x9dfe8,before+0x30,8);ep_write(s,0x9dfec,callback+0x28,8,before);
        ep_write(s,0x9dff0,prev,8,callback);ep_write(s,0x9dff4,before+0x30,8,callback+0x28);}
    if(ep_read(s,0x9dff8,callback+1,1)&&ep_read(s,0x9e000,callback,1))ep_post(s,worker+0x18,0x9e010);
    ep_recursive_unlock(s,worker);return 0;
}
static U ep_background_thread(Pools*s,U stack,U size,U priority)
{
    U worker=0x50aa08;
    ep_write(s,0x9dd04,worker+8,8,0);ep_write(s,0x9dd08,worker+0x10,4,0);ep_write(s,0x9dd0c,worker+0x18,8,0);
    ep_write(s,0x9dd10,worker+0x30,8,0);ep_write(s,0x9dd14,worker+0x38,8,worker+0x30);
    ep_write(s,0x9dd28,worker+0x22,1,0);ep_write(s,0x9dd2c,worker+0x20,1,0);ep_write(s,0x9dd30,worker+0x21,1,1);
    U args[6]={0xcd92f,0x9dd6c,worker,stack,size,(uint32_t)priority};
    U thread=ep_thread_factory(s,args,0x9dd48);ep_write(s,0x9dd5c,worker,8,thread);
    if(!thread)return UINT32_C(0x80000008);
    ep_once(s);return ep_register_work(s,worker,0x50aa48);
}
static void ep_string(Pools*s,U dest,U source,U bound)
{
    if(!bound){U byte=ep_read(s,0x5500,source,1);ep_write(s,0x5504,dest,1,byte);
        for(U i=1;byte;i++){byte=ep_read(s,0x5514,source+i,1);ep_write(s,0x5518,dest+i,1,byte);}return;}
    if(!source)return;
    U i=0;
    while(i<bound){U byte=ep_read(s,0x5538,source+i,1);ep_write(s,0x553c,dest+i,1,byte);i++;if(!byte)break;}
    U remaining=bound-i;
    if(remaining>=32)ep_stop(s,4,0x5580,remaining,0);
    U words=remaining&~UINT64_C(7);
    for(U j=0;j<words;j+=8)ep_write(s,0x5644,dest+i+j,8,0);
    for(U j=words;j<remaining;j++)ep_write(s,0x5664,dest+i+j,1,0);
}
static U ep_task(Pools*s,const U a[4])
{
    U o=a[0];uint32_t count=(uint32_t)a[3];(void)ep_named(s,a,0x376ac);
    ep_write(s,0x376b8,o,8,0xd5130);
    if((int32_t)count<=1)ep_stop(s,4,0x37ca4,0x291a4,0);
    if(!ep_read(s,0x376cc,0x508748,8))ep_stop(s,4,0x37ccc,0x291a4,0);
    if(ep_read(s,0x376d8,0x5087a0,8))ep_stop(s,4,0x37cf4,0x291a4,0);
    ep_write(s,0x376e8,o+0xd0,1,0);ep_write(s,0x376ec,o+0x40,8,0);ep_write(s,0x376ec,o+0x48,8,0);
    U pool=ep_read(s,0x376f0,0x508758,8);ep_write(s,0x376f4,o+0x50,4,0);ep_write(s,0x376f8,o+0x54,1,0);
    U resource=0;(void)ep_take(s,pool,&resource);ep_write(s,0x37700,o+0x58,8,resource);
    if(!resource)ep_stop(s,4,0x37acc,0x291a4,0);
    U p=ep_allocate(s,0x93ac8,0x80,0x37710);ep_write(s,0x37710,o+0x60,8,p);
    if(!p)ep_stop(s,4,0x37b00,0x291a4,0);
    ep_write(s,0x37720,o+0xa0,8,0);ep_write(s,0x37720,o+0xa8,8,0);
    ep_write(s,0x37728,o+0x90,8,count);ep_write(s,0x37728,o+0x98,8,0);
    p=ep_allocate(s,0x93ac8,(U)count*240,0x37730);ep_write(s,0x37730,o+0x78,8,p);
    if(!p)ep_stop(s,4,0x37b34,0x291a4,0);
    U n=ep_read(s,0x37738,o+0x90,8);p=ep_allocate(s,0x93ac8,n*8,0x37744);ep_write(s,0x37744,o+0x70,8,p);
    if(!p)ep_stop(s,4,0x37b68,0x291a4,0);
    n=ep_read(s,0x3774c,o+0x90,8);
    for(U i=1;i<n;i++){ep_write(s,0x37764,p+i*8,8,i);n=ep_read(s,0x3776c,o+0x90,8);}
    U bytes=(U)count*24;p=ep_allocate(s,0x93ac8,bytes,0x37790);ep_write(s,0x37790,o+0xb0,8,p);
    if(!p)ep_stop(s,4,0x37b9c,0x291a4,0);
    ep_zero(s,p,bytes);p=ep_allocate(s,0x93ac8,0x870,0x377ac);ep_write(s,0x377ac,o+0xb8,8,p);
    if(!p)ep_stop(s,4,0x37bd0,0x291a4,0);
    ep_zero(s,p,0x870);U clock=ep_read(s,0x377e8,0xd88a8,8);
    for(U i=0;i<9;i++){
        U table=0xd9ab0+i*0x30,buffer=ep_read(s,0x378a4,o+0xb8,8);
        int64_t index=(int32_t)ep_read(s,0x378ac,table,4);U row=buffer+(U)(index*240);
        ep_string(s,row+2,table+4,0);U source=ep_read(s,0x378c4,table+0x28,8);ep_write(s,0x378c8,row+0x50,8,source);
        if(i){U args[4]={source,2},v=ep_call(s,0x377f4,0xa4490,args,3,0x377f8);
            U next=ep_read(s,0x377f8,row+0x50,8);ep_write(s,0x37800,row+0x78,8,v);ep_write(s,0x37804,row+0xa8,8,v);
            args[0]=next;args[1]=4;v=ep_call(s,0x3780c,0xa4490,args,3,0x37810);
            next=ep_read(s,0x37810,row+0x50,8);ep_write(s,0x37818,row+0x80,8,v);ep_write(s,0x3781c,row+0xb0,8,v);
            args[0]=next;args[1]=8;v=ep_call(s,0x37824,0xa4490,args,3,0x37828);
            next=ep_read(s,0x37828,row+0x50,8);ep_write(s,0x37830,row+0x88,8,v);ep_write(s,0x37834,row+0xb8,8,v);
            args[0]=next;args[1]=2;v=ep_call(s,0x3783c,0xa46ec,args,3,0x37840);
            next=ep_read(s,0x37840,row+0x50,8);ep_write(s,0x37848,row+0x90,8,v);ep_write(s,0x3784c,row+0xc0,8,v);
            args[0]=next;args[1]=4;v=ep_call(s,0x37854,0xa46ec,args,3,0x37858);
            next=ep_read(s,0x37858,row+0x50,8);ep_write(s,0x37860,row+0x98,8,v);ep_write(s,0x37864,row+0xc8,8,v);
            args[0]=next;args[1]=8;v=ep_call(s,0x3786c,0xa46ec,args,3,0x37870);
            ep_write(s,0x37870,row+0xa0,8,v);ep_write(s,0x37874,row+0xd0,8,v);
        }else{U vt=ep_read(s,0x378d4,clock,8),fn=ep_read(s,0x378dc,vt+0x18,8),args[4]={clock};
            U v=ep_call(s,0x378e0,fn,args,1,0x378e4);vt=ep_read(s,0x378e4,clock,8);
            fn=ep_read(s,0x378f0,vt+0x30,8);args[1]=v;v=ep_call(s,0x378f4,fn,args,3,0x378f8);
            ep_write(s,0x378f8,row+0x90,8,v);ep_write(s,0x378fc,row+0xc0,8,v);}
    }
    U first=ep_read(s,0x37910,o+0x78,8);ep_write(s,0x37924,first,1,1);ep_write(s,0x37930,first+0x28,8,0x3e);
    ep_write(s,0x37938,first+0x40,8,0x1000);ep_string(s,first+2,0xbb0fa,0x20);
    U stack_size=ep_read(s,0x37940,first+0x40,8);ep_write(s,0x37948,first+0x30,1,0);
    p=ep_aligned(s,0x1000,stack_size,0x37950);ep_write(s,0x37950,first+0x38,8,p);
    if(!p)ep_stop(s,4,0x37c04,0x291a4,0);
    ep_write(s,0x37960,first+0x48,8,0);ep_write(s,0x37964,first+0x68,4,UINT32_MAX);ep_write(s,0x37968,first+0x70,8,0);
    for(unsigned j=0;j<6;j++)for(unsigned k=0;k<2;k++)ep_write(s,0x3796c+j*4,first+0x78+j*16+k*8,8,0);
    n=ep_read(s,0x37984,o+0x90,8);
    if(n>=2){U base=ep_read(s,0x37990,o+0x78,8);
        for(U i=1;i<n;i++){U row=base+i*240;ep_write(s,0x379b4,row,1,0);ep_write(s,0x379bc,row+0x28,8,0);
            ep_string(s,row+2,0xbb11b,0x20);ep_write(s,0x379c8,row+0x30,1,0);ep_write(s,0x379d0,row+0x48,8,0);
            ep_write(s,0x379d4,row+0x38,8,0);ep_write(s,0x379d4,row+0x40,8,0);ep_write(s,0x379d8,row+0x68,4,UINT32_MAX);
            pool=ep_read(s,0x379dc,0x508760,8);resource=0;(void)ep_take(s,pool,&resource);
            for(unsigned j=0;j<6;j++){U pc=j?0x379fc+(j-1)*4:0x379f4;
                ep_write(s,pc,row+0x78+j*16,8,0);ep_write(s,pc,row+0x80+j*16,8,0);
                if(!j)ep_write(s,0x379f8,row+0x70,8,resource);}
            n=ep_read(s,0x37a14,o+0x90,8);}}
    U q=ep_allocate(s,0x940b4,0x30,0x37a28);n=ep_read(s,0x37a28,o+0x90,4);ep_write(s,0x37a30,o+0x80,8,q);ep_queue_init(s,q,n,8);
    n=ep_read(s,0x37a38,o+0x90,8);for(U i=1;i<n;i++){q=ep_read(s,0x37a4c,o+0x80,8);(void)ep_push(s,q,i);n=ep_read(s,0x37a5c,o+0x90,8);}
    pool=ep_read(s,0x37a70,0x508758,8);resource=0;(void)ep_take(s,pool,&resource);ep_write(s,0x37a7c,o+0x68,8,resource);
    if(!resource)ep_stop(s,4,0x37c38,0x291a4,0);
    U threads=ep_read(s,0x37a84,o+0x78,8),stack=ep_read(s,0x37a88,threads+0x38,8),size=ep_read(s,0x37a88,threads+0x40,8);
    U priority=ep_read(s,0x37a8c,threads+0x28,1);U status=ep_background_thread(s,stack,size,priority);
    if(status)ep_stop(s,4,0x37ac0,0x291a4,0);
    ep_write(s,0x37c7c,0x5087a0,8,o);ep_write(s,0x37c80,o+0xc0,8,0x37d30);ep_write(s,0x37c80,o+0xc8,8,o+0x68);return o;
}
static U ep_constructor(Pools*s,U entry,const U a[4])
{
    U o=a[0],count=a[3],vt,slot,size,allocpc,storepc,readpc,publish;
    if(entry==0x37e98||entry==0x37680)return ep_task(s,a);
    if(entry==0x37378){(void)ep_named(s,a,0x37390);ep_write(s,0x37398,o,8,0xd50f8);
        if(!count)ep_stop(s,4,0x373c0,0x291a4,0);
        ep_write(s,0x373a8,o+0x40,8,count);ep_write(s,0x373a8,o+0x48,8,count);
        ep_write(s,0x373b4,o+0x50,8,0);ep_write(s,0x373b4,o+0x58,8,0);
        ep_write(s,0x373b8,0x508798,8,o);return o;}
    if(entry==0x341a0||entry==0x340c4){vt=0xd4f50;slot=0x508748;size=0x58;
        allocpc=0x34108;storepc=0x3410c;readpc=0x340fc;publish=0x34128;}
    else if(entry==0x2af1c||entry==0x2ae44){vt=0xd4c20;slot=0x5086f8;size=0x38;
        allocpc=0x2ae84;storepc=0x2ae88;readpc=0x2ae78;publish=0x2aea4;}
    else if(entry==0x34960||entry==0x347dc){vt=0xd5008;slot=0x508758;size=0x18;
        allocpc=0x3481c;storepc=0x34820;readpc=0x34810;publish=0x34880;}
    else if(entry==0x34bf8||entry==0x34abc){vt=0xd5048;slot=0x508760;size=8;
        allocpc=0x34aec;storepc=0x34af0;readpc=0;publish=0x34b4c;}
    else if(entry==0x3ac14||entry==0x3ab3c){vt=0xd5208;slot=0x5087b0;size=0x30;
        allocpc=0x3ab7c;storepc=0x3ab80;readpc=0x3ab70;publish=0x3ab9c;}
    else{ep_stop(s,4,entry,entry,0);return 0;}
    ep_base(s,a);U vpc=vt==0xd4f50?0x340ec:vt==0xd4c20?0x2ae6c:vt==0xd5008?0x34804:vt==0xd5048?0x34ae0:0x3ab64;
    ep_write(s,vpc,o,8,vt);
    if(!count||(vt==0xd4f50&&count==1))ep_stop(s,4,vpc+4,0x291a4,0);
    if(readpc&&ep_read(s,readpc,slot,8))ep_stop(s,4,readpc+4,0x291a4,0);
    U q=ep_allocate(s,0x940b4,0x30,allocpc+4);ep_write(s,storepc,o+0x50,8,q);ep_bulk(s,o,count,size);
    if(vt==0xd5008||vt==0xd5048){unsigned semaphore=vt==0xd5048;
        U n=ep_read(s,semaphore?0x34b04:0x34834,o+0x40,8),i=0;
        while(i<n){q=ep_read(s,semaphore?0x34b10:0x34840,o+0x50,8);U resource=0;
            (void)ep_pop_blocking(s,q,&resource);ep_write(s,0xa5614,resource,8,0);
            if(!semaphore){ep_write(s,0x3485c,resource+8,8,0);ep_write(s,0x3485c,resource+16,8,0);}
            q=ep_read(s,semaphore?0x34b24:0x34860,o+0x50,8);ep_push_blocking(s,q,resource);
            n=ep_read(s,semaphore?0x34b30:0x34868,o+0x40,8);i++;}}
    ep_write(s,publish,slot,8,o);return o;
}
static int ep_run(const mapper_bus*bus,U entry,const U a[4],U ret,U daif,unsigned profile,
    service_table_invoke_fn invoke,void*opaque,environment_pool_result*out,unsigned take)
{
    if(!out)return 4;
    memset(out,0,sizeof(*out));out->daif=daif;
    Pools*s=calloc(1,sizeof(*s));if(!s){out->status=4;out->stop=entry;return 4;}
    s->bus=bus;s->out=out;s->invoke=invoke;s->opaque=opaque;s->profile=profile;
    Pools*previous=environment_active;environment_active=s;
    if(!setjmp(s->escape)){
        if(!bus||!a||profile!=ENVIRONMENT_POOL_SERIALIZED_SINGLE_PE)ep_stop(s,4,entry,profile,0);
        if(take||entry==0x34a70){out->value=ep_take(s,a[0],&out->resource);if(entry==0x34a70)out->value=out->resource;}
        else out->value=ep_constructor(s,entry,a);
        out->stop=ret;out->returned=1;
    }
    environment_active=previous;free(s->factory_storage);free(s);return(int)out->status;
}
int runtime_environment_pool_reference(const mapper_bus*bus,U entry,const U a[4],U ret,U daif,
    unsigned profile,service_table_invoke_fn invoke,void*opaque,environment_pool_result*out)
{return ep_run(bus,entry,a,ret,daif,profile,invoke,opaque,out,0);}
int runtime_environment_pool_take(const mapper_bus*bus,U pool,U ret,U daif,unsigned profile,
    service_table_invoke_fn invoke,void*opaque,environment_pool_result*out)
{U a[4]={pool};return ep_run(bus,0x3464c,a,ret,daif,profile,invoke,opaque,out,1);}
