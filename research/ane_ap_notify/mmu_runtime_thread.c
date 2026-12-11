/* Independent first-System-Thread algorithm from the actual 7c14 caller.
 * Reuse the checked boundary-tag/mutex algorithms, never their saved RAM or
 * the old prefix entry. Ordinary RAM writes retain target instruction order.
 */
#include "mmu_runtime_thread.h"
#define runtime_heap_reference thread_unused_retained_heap_prefix
#include "mmu_runtime_heap.c"
#undef runtime_heap_reference

typedef struct {
    Heap heap;heap_result scratch;thread_result *result;U daif;
    mapper_action_fn architecture;void *architecture_opaque;
    U registry_old;
} Thread;

static U thread_architecture(Thread*t,unsigned kind,U pc,U operand,U explicit_value)
{
    if(!t->architecture)return explicit_value;
    U value;
    if(!t->architecture(t->architecture_opaque,kind,pc,operand,&value))
        stop(&t->heap,pc,THREAD_REFERENCE_NEEDS_ARCHITECTURE);
    return value;
}

static void zero64(Heap *h,U p,U pc)
{for(unsigned i=0;i<64;i+=16)put(h,p+i,0,0,16,pc+i/4);}

/* Exact small/middle 935b4 zero-store grouping, including overlapping tails. */
static void zero_native(Thread*t,U address,U length)
{
    Heap*h=&t->heap;
    if(length<64){
        U p=address,remaining=length;
        while(remaining>=8){put(h,p,0,0,8,0x936a8);p+=8;remaining-=8;}
        while(remaining){put(h,p,0,0,1,0x936bc);p++;remaining--;}
        return;
    }
    if(length>=1024){
        zero64(h,address,0x93560);
        U cursor=(address+64)&~UINT64_C(63),end=address+length,remaining=end-(cursor+64);
        if(end>cursor+64)for(;;){
            if(!t->architecture)stop(h,0x93588,THREAD_REFERENCE_NEEDS_ARCHITECTURE);
            (void)thread_architecture(t,THREAD_DC_ZVA,0x93588,cursor,0);
            cursor+=64;U previous=remaining;remaining-=64;if(previous<=64)break;
        }
        cursor+=remaining;zero64(h,cursor,0x9359c);return;
    }
    zero64(h,address,0x93648);
    U p=(address+64)&~UINT64_C(63),end=address+length;
    while(p+64<end){zero64(h,p,0x93670);p+=64;}
    zero64(h,end-64,0x93690);
}

/* Same target936D0 memcpy algorithm already used by callback-vector realloc:
 * preserve its paired loads/stores and overlapping tail grouping. */
static void copy_load32(Heap*h,U pc,U source,U data[4])
{for(unsigned i=0;i<4;i++)data[i]=get(h,source+8*i,8,pc+4*(i/2));}
static void copy_store32(Heap*h,U pc,U dest,const U data[4])
{put(h,dest,data[0],data[1],16,pc);put(h,dest+16,data[2],data[3],16,pc+4);}
static void copy_native(Heap*h,U dest,U source,U size)
{
    if(dest-source<size)stop(h,0x93828,1);
    if(size<64){
        while(size>=8){U value=get(h,source,8,0x937f8);put(h,dest,value,0,8,0x937fc);source+=8;dest+=8;size-=8;}
        while(size){U value=get(h,source++,1,0x93810);put(h,dest++,value,0,1,0x93814);size--;}
        return;
    }
    U delta=size<1024?0x80:0,first[4],pending[4],tail[4];
    U cursor=(dest+32)&~UINT64_C(31),offset=cursor-dest;
    copy_load32(h,0x93700+delta,source,first);source+=offset;
    copy_load32(h,0x93710+delta,source,pending);source+=32;size-=offset;
    copy_store32(h,0x93720+delta,dest,first);
    U previous=size;size-=64;
    if(previous>64)for(;;){
        copy_store32(h,0x93730+delta,cursor,pending);cursor+=32;
        copy_load32(h,0x9373c+delta,source,pending);source+=32;
        previous=size;size-=32;if(previous<=32)break;
    }
    source+=size;copy_load32(h,0x93754+delta,source,tail);
    copy_store32(h,0x9375c+delta,cursor,pending);cursor+=size;
    copy_store32(h,0x93768+delta,cursor+32,tail);
}

/* The actual 9f300 prefix checks its saved guard before returning the lock
 * token to either malloc wrapper. Neither the guard nor the heap is supplied
 * by this reference: both are reads from this lifecycle's RAM. */
static U heap_enter(Thread *t)
{
    Heap *h=&t->heap;
    U guard=get(h,0xd9cb0,8,0x9f328);
    U status=take_lock(h,0x50ac70),heap=get(h,0x50ae20,8,0x9f33c);
    if(!heap)stop(h,0x9f388,1);
    if(get(h,0xd9cb0,8,0x9f360)!=guard)stop(h,0x9f428,2);
    return status;
}

static U malloc_native(Thread *t,U request)
{
    Heap *h=&t->heap;U status=heap_enter(t);
    U heap=get(h,0x50ae20,8,0x9f4bc);
    U user=allocate(h,heap,request);
    drop_lock(h,0x50ac70,status);return user;
}

/* 9f6f4: the two first-thread allocations request alignments 8 and 1.
 * Keep the real power-of-two and over-allocation/tag algorithm instead of
 * treating that wrapper as an allocation-return service. */
static U aligned_native(Thread *t,U alignment,U request)
{
    Heap *h=&t->heap;
    if(!alignment||(alignment&(alignment-1)))return 0;
    U status=heap_enter(t),extra=0,user=0;
    if(alignment>=9){
        if(request>UINT64_MAX-16-alignment)goto done;
        extra=alignment+15;
    }
    U heap=get(h,0x50ae20,8,0x9f764);
    user=allocate(h,heap,request+extra);
    if(extra&&user){
        U aligned=(user+extra)&(0-alignment);
        put(h,aligned-16,user,UINT64_C(0xab5c155a),16,0x9f790);
        user=aligned;
    }
done:
    drop_lock(h,0x50ac70,status);return user;
}

static void free_native(Thread *t,U user)
{
    Heap *h=&t->heap;if(!user)return;
    if(get(h,user-8,8,0x9f7bc)==UINT64_C(0xab5c155a))user=get(h,user-16,8,0x9f7d4);
    U status=heap_enter(t),heap=get(h,0x50ae20,8,0x9f7e4);
    release_block(h,heap,user);drop_lock(h,0x50ac70,status);
}

/* All three accounting routes use the same real virtual timer query. At
 * this model's boundary CNTPCT is external, so stop at its MRS, after the
 * actual RAM dispatch reads, before any offset/count write. */
static void query_clock_strict(Thread *t,U vtable_pc)
{
    Heap *h=&t->heap;
    U vtable=get(h,0xd9d08,8,vtable_pc);
    if(get(h,vtable+24,8,0xa50d8)!=0x94644)stop(h,0xa50dc,1);
    stop(h,0x94644,THREAD_REFERENCE_NEEDS_CNTPCT);
}

static U disable_irq(Thread *t)
{
    Heap *h=&t->heap;
    U old=thread_architecture(t,MAPPER_MRS,0x9466c,UINT64_C(0xd53b4228),t->daif);
    t->daif=old;
    (void)thread_architecture(t,MAPPER_DAIFSET,0x94670,2,0);t->daif|=128;
    if(!(old&128)&&(get(h,0xb0380,1,0x94684)&4)){
        if(get(h,0x50ab18,8,0x94690))query_clock_strict(t,0x946a0);
    }
    return !(old&128);
}

static void restore_irq(Thread *t,U enable)
{
    Heap *h=&t->heap;if(!enable)return;
    if(get(h,0xb0380,1,0x946dc)&4){
        if(get(h,0x50ab18,8,0x946e8))query_clock_strict(t,0x946f8);
    }
    (void)thread_architecture(t,MAPPER_DAIFCLR,0x94708,2,0);t->daif&=~UINT64_C(128);
}

static U spin_take(Thread *t,U lock)
{
    Heap *h=&t->heap;U enabled=disable_irq(t);
    if(get(h,lock,4,0x968b8))return 0x20002;
    put(h,lock,enabled+1,0,4,0x968d4);return 0;
}

static void spin_drop(Thread *t,U lock,U status)
{
    Heap *h=&t->heap;if((uint32_t)status)return;
    U value=get(h,lock,4,0x968e0);
    put(h,lock,0,0,4,0x968ec);restore_irq(t,(uint32_t)(value-1));
}

static void callback_register(Thread *t,uint32_t tag,uint32_t flags,U function,U argument);

/* a02b8: real five callback registrations, guarded by its actual runtime byte. */
static void callbacks_init(Thread *t)
{
    Heap *h=&t->heap;U status=take_lock(h,0xda0e8);
    if(!(get(h,0x50aaf0,1,0xa02d4)&1)){
        put(h,0x50aaf0,1,0,1,0xa0300);
        callback_register(t,0x43737472,0x101,0xa085c,0xda098);
        callback_register(t,0x43766572,0x200,0xa0a44,0);
        callback_register(t,0x4374696d,0x100,0xa0aac,0);
        callback_register(t,0x43726738,0x401,0xa0988,0);
        callback_register(t,0x43637374,0x400,0xa08b4,0);
    }
    drop_lock(h,0xda0e8,status);
}

static void callback_register(Thread *t,uint32_t tag,uint32_t flags,U function,U argument)
{
    Heap *h=&t->heap;if(!function)return;
    U node=malloc_native(t,40);if(!node)stop(h,0xa02b0,2);
    put(h,node,(U)tag|((U)flags<<32),0,8,0xa025c);
    put(h,node+8,function,argument,16,0xa0260);
    callbacks_init(t);
    U status=take_lock(h,0xda0e8),tail=get(h,0xda068,8,0xa0278);
    put(h,node+24,0,0,8,0xa0288);
    put(h,node+32,tail,0,8,0xa028c);
    put(h,tail,node,0,8,0xa0290);
    put(h,0xda068,node+24,0,8,0xa0294);
    drop_lock(h,0xda0e8,status);
}

static U registry_grow(Thread *t,uint32_t capacity)
{
    Heap *h=&t->heap;
    uint32_t old_count=(uint32_t)get(h,0x50ae18,4,0x9b190);
    U old_table=get(h,0x50ae10,8,0x9b194);
    t->registry_old=old_table;
    U table=malloc_native(t,(U)capacity*8);if(!table)stop(h,0x9b1f8,2);
    copy_native(h,table,old_table,(U)old_count*8);
    zero_native(t,table+(U)old_count*8,(U)(uint32_t)(capacity-old_count)*8);
    (void)spin_take(t,0x50a5a0);
    put(h,0x50ae10,table,0,8,0x9b1d8);
    put(h,0x50ae18,capacity,0,4,0x9b1e0);
    spin_drop(t,0x50a5a0,0);
    free_native(t,old_table);return table;
}

/* a4ba8 event1 through its first actual timer query. Counter has no default.
 * Return only when the target disables this accounting feature altogether. */
static void first_current_accounting(Thread *t)
{
    Heap *h=&t->heap;U flags=get(h,0xb0380,4,0xa4bcc);
    if(!(flags&2)||get(h,0xd9e28,8,0xa4bd8)==4)return;
    (void)get(h,0x50ab20,8,0xa4c00);
    U active=get(h,0x50ab08,1,0xa4c04);
    /* Event1's real switch arm selects current->accounting and current->ID. */
    U current=get(h,0xd9e28,8,0xa4bd8);
    (void)get(h,current+0xa8,8,0xa4c34);
    (void)get(h,current+0x10,8,0xa4c38);
    if(!active&&(flags&8)){
        (void)disable_irq(t);
        t->daif=thread_architecture(t,MAPPER_MRS,0xa4e40,UINT64_C(0xd53b4228),t->daif);
        (void)thread_architecture(t,MAPPER_DAIFSET,0xa4e44,1,0);t->daif|=64;
    }
    query_clock_strict(t,active?0xa4c74:0xa4ce8);
}

/* Shared actual9B6E4..764 request tail. Its initial IRQ disable may itself
 * need a fresh clock input; callers reach this helper only after it returns. */
static U request_after_disable(Thread*t,U original_daif,U *current_result)
{
    Heap*h=&t->heap;U scheduler_lock=spin_take(t,0x50ac34);
    U current=get(h,0xd9e28,8,0x9b6ec);if(current_result)*current_result=current;
    if(current==4)stop(h,0x9b7c8,102);
    U el=thread_architecture(t,MAPPER_MRS,0x94754,UINT64_C(0xd5384248),4);
    if(!(el&12))stop(h,0x94770,102);
    U spsel=thread_architecture(t,MAPPER_MRS,0x94760,UINT64_C(0xd5384208),0);
    U el1t=!(spsel&1),in_exception=get(h,0x50ac29,1,0x9b704);
    if(el1t){
        current=get(h,0xd9e28,8,0x9b710);
        U mode=get(h,current+0x2a,1,0x9b71c);
        if(((!(original_daif&128))|in_exception)!=1)stop(h,0x9b814,102);
        if((((original_daif>>7)&1)|in_exception)==1&&mode)stop(h,0x9b7e8,102);
    }
    if(in_exception&1){put(h,0x50ac2a,1,0,1,0x9b7c0);stop(h,0x9b774,102);}
    put(h,0x50ac2a,0,0,1,0x9b750);
    spin_drop(t,0x50ac34,scheduler_lock);
    put(h,0x50ac28,1,0,1,0x9b75c);
    return el1t?0x9b764:0x9b768;
}

static int thread_factory(const U arguments[6],U caller_return,U currentel,U spsel,
    U daif,thread_read_fn read,thread_write_fn write,thread_backed_fn backed,
    mapper_action_fn architecture,void*architecture_opaque,thread_result *out,U *final_daif)
{
    memset(out,0,sizeof(*out));
    Thread state={.result=out,.daif=daif,.architecture=architecture,
        .architecture_opaque=architecture_opaque},*t=&state;Heap *h=&t->heap;
    h->read=read;h->write=write;h->backed=backed;h->out=&t->scratch;
    int error=setjmp(h->escape);
    if(error){out->stop=h->out->stop;out->missing=h->out->missing;
        out->missing_size=h->out->missing_size;*final_daif=t->daif;return error;}
    if(currentel!=4||spsel!=0||(daif&~UINT64_C(0x3c0)))stop(h,0x9b224,1);
    U name=arguments[0],entry=arguments[1],argument=arguments[2];
    U stack=arguments[3],stack_size=arguments[4];uint32_t priority=(uint32_t)arguments[5];
    if(((priority-63)&255)<194){out->stop=caller_return;*final_daif=t->daif;return 0;}

    out->request_thread=0xb0;
    U thread=aligned_native(t,8,out->request_thread);out->thread=thread;
    if(!thread)stop(h,0x9b450,2);
    zero_native(t,thread,0xb0);
    out->request_context=0x348;
    U context=aligned_native(t,1,out->request_context);out->context=context;
    put(h,thread+0x48,context,0,8,0x9b29c);
    if(!context)stop(h,0x9b448,2);
    U current=get(h,0xd9e28,8,0x9b2a8);out->current=current;
    U adopting=!stack_size,owned_stack=0;
    if(stack_size){
        if((stack_size|stack)&15)stop(h,0x9b440,1);
        if(!stack){stack=aligned_native(t,16,stack_size);if(!stack)stop(h,0x9b440,2);owned_stack=2;}
    }else{
        if(current!=4)stop(h,0x9b440,1);
        stack=get(h,0xd4120,8,0x9b2e8);stack_size=get(h,0xb0170,4,0x9b2f0);
    }
    U poison_size=adopting?16:stack_size;
    for(U i=0;i+8<=poison_size;i+=8)put(h,stack+i,UINT64_C(0x4b434154534b5452),0,8,0x96868);
    put(h,thread+0x2a,0x100,0,2,0x9b334);
    put(h,thread+0x18,0,name,16,0x9b33c);
    put(h,thread+0x29,priority,0,1,0x9b340);
    put(h,thread+0x28,priority,0,1,0x9b344);
    put(h,thread+0x2c,0,0,1,0x9b348);
    put(h,thread+0x30,owned_stack,0,4,0x9b34c);
    put(h,thread+0x38,stack,stack_size,16,0x9b350);
    put(h,thread+0x70,thread+0x50,0,8,0x9b354);
    U accounting=0;
    if(get(h,0xb0380,1,0xa4a64)&2){accounting=malloc_native(t,64);zero_native(t,accounting,64);}
    put(h,thread+0x90,0,0,8,0x9b364);
    put(h,thread+0xa0,0,accounting,16,0x9b36c);
    put(h,thread+0x98,0,0,8,0x9b378);
    zero_native(t,context,0x348);
    put(h,context,argument,entry,16,0x9b384);
    put(h,context+0xe8,UINT64_C(0x7777777777777700),0,8,0x9b394);
    put(h,context+0x110,0x300000,0,4,0x9b39c);
    U observed_el=thread_architecture(t,MAPPER_MRS,0x9b3a0,UINT64_C(0xd5384248),currentel);
    put(h,context+0x108,observed_el==8?8:4,0,4,0x9b3bc);
    put(h,context+0xf8,(stack+stack_size)&~UINT64_C(15),0x9c254,16,0x9b3c0);
    if(adopting){
        (void)thread_architecture(t,MAPPER_MSR,0x9b3c8,context,0);
        out->tpidrro=context; /* actual9b3c8 MSR; custom-stack branch skips. */
    }

    if(!get(h,0x50a5a4,1,0x9b3d0)){
        for(U offset=0;offset<0x400;offset+=16)
            put(h,0x50a5b8+offset,0,0x50a5b8+offset,16,0x9b610);
        put(h,0x50a5a4,1,0,1,0x9b61c);
    }
    U registry_lock=take_lock(h,0x50a9c8);
    uint32_t capacity=(uint32_t)get(h,0x50ae18,4,0x9b3ec);
    U table=get(h,0x50ae10,8,0x9b3f0),id=0;
    while(id<capacity&&get(h,table+id*8,8,0x9b404))id++;
    if(id==capacity){table=registry_grow(t,capacity+8);id=capacity;}
    put(h,table+id*8,thread,0,8,0x9b468);
    put(h,thread+0x10,id,0,8,0x9b46c);
    drop_lock(h,0x50a9c8,registry_lock);

    U ready_lock=spin_take(t,0x50ac34);
    if(!get(h,thread+0x2a,1,0x9b530)){
        U head=0x50a5b8+16*priority,tail=get(h,head+8,8,0x9b67c);
        put(h,thread,0,tail,16,0x9b684);
        put(h,tail,thread,0,8,0x9b688);
        put(h,head+8,thread,0,8,0x9b68c);
        put(h,0x50a5a8,get(h,0x50a5a8,8,0x9b694)|(UINT64_C(1)<<(priority&63)),0,8,0x9b69c);
        put(h,0x50a5b0,(uint32_t)get(h,0x50a5b0,4,0x9b6a4)+1,0,4,0x9b6ac);
    }
    if(!(get(h,0x50a9b8,1,0x9b548)&1)){
        callback_register(t,0x4372746b,0x300,0x9b824,0);
        put(h,0x50a9b8,1,0,1,0x9b578);
    }
    if(adopting){
        put(h,0xd9e28,thread,0,8,0x9b584);out->current=thread;
        U enabled=disable_irq(t);first_current_accounting(t);restore_irq(t,enabled);
    }
    spin_drop(t,0x50ac34,ready_lock);
    if(!adopting){
        if(current==4){out->stop=caller_return;*final_daif=t->daif;return 0;}
        U live=get(h,0xd9e28,8,0x9b5ac),previous_priority=0;
        if(live!=4&&!get(h,live+0x2a,1,0x9b5b8))previous_priority=get(h,live+0x28,1,0x9b5d4);
        if(previous_priority>=priority){out->stop=caller_return;*final_daif=t->daif;return 0;}
    }

    /* The accounting-disabled input can reach the genuine EL1t request/SVC.
     * The ordinary feature-enabled input stops strictly at CNTPCT above. */
    U original_daif=thread_architecture(t,MAPPER_MRS,0x9b6d8,UINT64_C(0xd53b4237),t->daif);
    (void)disable_irq(t);
    out->stop=request_after_disable(t,original_daif,NULL);*final_daif=t->daif;return 0;
}

int runtime_thread_reference(const U registers[31],U sp,U currentel,U spsel,
    U daif,thread_read_fn read,thread_write_fn write,thread_backed_fn backed,thread_result*out)
{
    (void)registers;(void)sp;
    const U arguments[6]={0xb46c0,1,0,0,0,1};U final_daif;
    return thread_factory(arguments,0,currentel,spsel,daif,read,write,backed,NULL,NULL,out,&final_daif);
}

int runtime_thread_factory_reference(const U arguments[6],U caller_return,U currentel,U spsel,
    U daif,thread_read_fn read,thread_write_fn write,thread_backed_fn backed,thread_factory_result*out)
{
    if(!out)return 1;
    memset(out,0,sizeof(*out));out->daif=daif;
    if(!arguments||!read||!write||!backed){out->status=1;out->state.stop=0x9b200;return 1;}
    out->status=thread_factory(arguments,caller_return,currentel,spsel,daif,read,write,backed,NULL,NULL,&out->state,&out->daif);
    if(!out->status&&out->state.stop==caller_return){out->returned=1;out->value=out->state.thread;}
    return (int)out->status;
}

int runtime_thread_factory_with_architecture(const U arguments[6],U caller_return,U currentel,U spsel,
    U daif,thread_read_fn read,thread_write_fn write,thread_backed_fn backed,
    mapper_action_fn architecture,void*opaque,thread_factory_result*out)
{
    if(!out)return 1;
    memset(out,0,sizeof(*out));out->daif=daif;
    if(!arguments||!read||!write||!backed||!architecture){
        out->status=THREAD_REFERENCE_NEEDS_ARCHITECTURE;out->state.stop=0x9b200;
        return (int)out->status;
    }
    out->status=thread_factory(arguments,caller_return,currentel,spsel,daif,read,write,backed,
        architecture,opaque,&out->state,&out->daif);
    if(!out->status&&out->state.stop==caller_return){out->returned=1;out->value=out->state.thread;}
    return (int)out->status;
}

int runtime_thread_control_reference(U receiver,U command,U argument,U caller_return,U daif,
    thread_read_fn read,thread_write_fn write,thread_backed_fn backed,
    mapper_action_fn architecture,void*opaque,thread_control_result*out)
{
    if(!out)return 1;
    memset(out,0,sizeof(*out));out->daif=daif;
    if(!read||!write||!backed||!architecture){out->status=104;out->stop=0x9bc20;return 104;}
    Thread state={.daif=daif,.architecture=architecture,.architecture_opaque=opaque},*t=&state;
    Heap*h=&t->heap;h->read=read;h->write=write;h->backed=backed;h->out=&t->scratch;
    int error=setjmp(h->escape);
    if(error){out->stop=h->out->stop;out->missing=h->out->missing;
        out->width=h->out->missing_size;out->daif=t->daif;out->status=(unsigned)error;return error;}
    if(daif&~UINT64_C(0x3c0))stop(h,0x9bc20,1);
    U selected=receiver?receiver:get(h,0xd9e28,8,0x9bee0);
    U id=selected==4?UINT32_MAX:get(h,selected+0x10,8,0x9bc4c);
    U current=get(h,0xd9e28,8,0x9bc50),registry_status=spin_take(t,0x50a5a0);
    U capacity=get(h,0x50ae18,4,0x9bf4c),thread=0;
    if(capacity>id){U table=get(h,0x50ae10,8,0x9bf5c);thread=get(h,table+8*id,8,0x9bf60);}
    spin_drop(t,0x50a5a0,registry_status);out->thread=thread;
    U value=UINT32_C(0x80000001);
    uint32_t index=(uint32_t)command-4;
    if(thread&&index<=7){
        int32_t displacement=(int32_t)get(h,0x9bef0+4*index,4,0x9bc78);
        out->target=UINT64_C(0x9bc74)+(int64_t)displacement;
        if((uint32_t)command!=9||out->target!=0x9bcc0)stop(h,0x9bc84,102);
        U old=get(h,thread+0x2b,1,0x9bcc0);
        value=0;
        if(old!=argument){
            U status=spin_take(t,0x50ac34),callback=0;
            if(argument==2){
                put(h,thread+0x2b,2,0,1,0x9bdd0);
                if(thread==current)callback=get(h,0x50ac78,8,0x9bde0);
            }else if(argument==1){
                put(h,thread+0x2b,1,0,1,0x9bd80);
                if(thread==current)callback=get(h,0x50ac68,8,0x9bd90);
            }else value=UINT32_C(0x80000001);
            if(callback){out->target=callback;stop(h,0x9bde8,105);}
            spin_drop(t,0x50ac34,status);
        }
    }
    out->value=value;out->stop=caller_return;out->daif=t->daif;out->returned=1;return 0;
}

int runtime_thread_registry_reserve(U count,U caller_return,U daif,
    thread_read_fn read,thread_write_fn write,thread_backed_fn backed,
    mapper_action_fn architecture,void*opaque,thread_reserve_result*out)
{
    if(!out)return 1;
    memset(out,0,sizeof(*out));out->daif=daif;
    if(!read||!write||!backed||!architecture){out->status=104;out->stop=0x9c350;return 104;}
    Thread state={.daif=daif,.architecture=architecture,.architecture_opaque=opaque},*t=&state;
    Heap*h=&t->heap;h->read=read;h->write=write;h->backed=backed;h->out=&t->scratch;
    int error=setjmp(h->escape);
    if(error){out->stop=h->out->stop;out->missing=h->out->missing;
        out->width=h->out->missing_size;out->daif=t->daif;out->status=(unsigned)error;return error;}
    if(daif&~UINT64_C(0x3c0))stop(h,0x9c350,1);
    U status=take_lock(h,0x50a9c8);
    uint32_t capacity=(uint32_t)get(h,0x50ae18,4,0x9c368);
    out->old_capacity=capacity;out->new_capacity=capacity;
    if(capacity<(uint32_t)count){
        out->new_table=registry_grow(t,(uint32_t)count);
        out->old_table=t->registry_old;out->new_capacity=(uint32_t)count;
    }
    drop_lock(h,0x50a9c8,status);
    out->stop=caller_return;out->daif=t->daif;out->returned=1;return 0;
}

/* Reuse timer/active-accounting code under private export names so this
 * one-file API can also link beside service_table+timer.c. */
#define get thread_timer_get
#define put thread_timer_put
#define runtime_timer_reference thread_timer_reference_internal
#define timer_accounting_phase thread_timer_accounting_phase_internal
#define timer_accounting_start thread_timer_accounting_start_internal
#define timer_accounting_end thread_timer_accounting_end_internal
#include "mmu_runtime_timer.c"
#undef get
#undef put
#undef runtime_timer_reference
#undef timer_accounting_phase
#undef timer_accounting_start
#undef timer_accounting_end

typedef struct {Thread thread;thread_accounting_result *out;} AccountingResume;
static int resume_timer_read(void *opaque,U pc,U address,unsigned width,U *value)
{AccountingResume*s=opaque;*value=get(&s->thread.heap,address,width,pc);return 1;}
static int resume_timer_write(void *opaque,U pc,U address,unsigned width,U value)
{AccountingResume*s=opaque;put(&s->thread.heap,address,value,0,width,pc);return 1;}
static int resume_timer_arch(void *opaque,U pc,unsigned reg_id,U *value)
{
    AccountingResume*s=opaque;Thread*t=&s->thread;
    if(reg_id!=TIMER_CNTPCT_EL0||pc!=0x94644)return 0;
    return t->architecture(t->architecture_opaque,MAPPER_MRS,pc,UINT64_C(0xd53be028),value);
}
static U resume_ticks(AccountingResume*s,U object,U return_pc)
{
    timer_result r;Thread*t=&s->thread;
    int status=thread_timer_reference_internal(0x94644,object,0,0,0,return_pc,t->daif,
        resume_timer_read,resume_timer_write,resume_timer_arch,s,&r);
    s->out->counter_reads+=r.counter_reads;t->daif=r.daif;
    if(status){
        if(status==TIMER_MISSING_ARCH&&r.stop==0x94644)
            stop(&t->heap,r.stop,THREAD_REFERENCE_NEEDS_CNTPCT);
        t->heap.out->missing=r.missing;t->heap.out->missing_size=r.missing_size;
        stop(&t->heap,r.stop,102);
    }
    return r.value;
}
static U resume_accounting_read(void*opaque,U pc,U address,unsigned width)
{U value;resume_timer_read(opaque,pc,address,width,&value);return value;}
static void resume_accounting_write(void*opaque,U pc,U address,unsigned width,U value)
{(void)resume_timer_write(opaque,pc,address,width,value);}
static U resume_accounting_ticks(void*opaque,U vptr_pc,U slot_pc,U call_pc)
{
    AccountingResume*s=opaque;Heap*h=&s->thread.heap;
    U vt=get(h,0xd9d08,8,vptr_pc),fn=get(h,vt+0x18,8,slot_pc);
    if(fn!=0x94644){h->out->missing=fn;stop(h,call_pc,102);}
    return resume_ticks(s,0xd9d08,call_pc+4);
}
static U resume_disable_irq(AccountingResume*s);
static unsigned resume_accounting_disable(void*opaque)
{return(unsigned)resume_disable_irq(opaque);}
static void resume_accounting_external(void*opaque,U pc,U target,U a,U b)
{
    AccountingResume*s=opaque;(void)a;(void)b;
    s->thread.heap.out->missing=target;stop(&s->thread.heap,pc,102);
}
static void resume_phase(AccountingResume*s,unsigned phase,unsigned require_started)
{
    timer_accounting_services services={s,resume_accounting_read,resume_accounting_write,
        resume_accounting_ticks,resume_accounting_disable,resume_accounting_external};
    thread_timer_accounting_phase_internal(&services,phase,require_started);
}
static U resume_disable_irq(AccountingResume*s)
{
    Thread*t=&s->thread;Heap*h=&t->heap;
    U old=thread_architecture(t,MAPPER_MRS,0x9466c,UINT64_C(0xd53b4228),t->daif);
    t->daif=old;(void)thread_architecture(t,MAPPER_DAIFSET,0x94670,2,0);t->daif|=128;
    if(!(old&128)&&(get(h,0xb0380,1,0x94684)&4)&&get(h,0x50ab18,8,0x94690)){
        U timestamp=resume_accounting_ticks(s,0x946a0,0xa50d8,0xa50dc);
        U object=get(h,0x50ab18,8,0x946a8);
        timer_accounting_services services={s,resume_accounting_read,resume_accounting_write,
            resume_accounting_ticks,resume_accounting_disable,resume_accounting_external};
        thread_timer_accounting_start_internal(&services,object,timestamp);
    }
    return !(old&128);
}
/* Actual A4F24 event2/4 path. A previous active range requires A4B74;
 * preserve that precise boundary outside this captured lifecycle. */
static void resume_pair(AccountingResume*s,U object,U timestamp,unsigned event,
    unsigned increment,unsigned start)
{
    Heap*h=&s->thread.heap;
    if(!(get(h,0xb0380,4,0xa4f6c)&event))return;
    if(get(h,0x50ab18,8,0xa4f7c))stop(h,0xa4b74,102);
    if(!start)return;
    U field=object+(event==4?0x20:0);
    put(h,field,timestamp,0,8,0xa4f98);
    if(increment)put(h,field+0x18,get(h,field+0x18,8,0xa4fa0)+1,0,8,0xa4fa8);
}

int runtime_thread_accounting_resume94644(const U registers[31],U sp,U daif,
    thread_read_fn read,thread_write_fn write,thread_backed_fn backed,
    mapper_action_fn architecture,void*opaque,thread_accounting_result*out)
{
    if(!out)return 1;
    memset(out,0,sizeof(*out));out->stop=0x94644;out->daif=daif;
    if(!registers||!read||!write||!backed||!architecture){out->status=104;return 104;}
    AccountingResume state={.out=out},*s=&state;Thread*t=&s->thread;Heap*h=&t->heap;
    t->daif=daif;t->architecture=architecture;t->architecture_opaque=opaque;
    h->read=read;h->write=write;h->backed=backed;h->out=&t->scratch;
    int error=setjmp(h->escape);
    if(error){out->stop=h->out->stop;out->missing=h->out->missing;
        out->width=h->out->missing_size;out->daif=t->daif;out->status=(unsigned)error;return error;}
    if(registers[30]!=0xa4cf0||registers[20]!=1||(daif&~UINT64_C(0x3c0)))stop(h,0xa4cf0,102);
    U now=resume_ticks(s,registers[0],registers[30]);out->timestamp=now;
    U flags=registers[24],object=registers[23],notify=(uint32_t)registers[21];out->accounting=object;
    resume_phase(s,0,1);
    if(registers[19]==3&&!(registers[22]&1))stop(h,0xa4d24,102);
    if((flags&16)&&get(h,0x50acb0,1,0xa4d5c)&&!get(h,0x50acb6,1,0xa4d64))stop(h,0xa4d6c,102);
    if(flags&128)stop(h,0xa4e58,102);
    resume_pair(s,object,now,2,(uint32_t)registers[22],1);
    resume_pair(s,object,now,4,0,(unsigned)notify);
    if(notify)resume_phase(s,1,0);
    put(h,0x50ab18,object,0,8,0xa4e18);put(h,0x50ab20,registers[20],0,8,0xa4e1c);
    if(flags&8){
        t->daif=thread_architecture(t,MAPPER_MRS,0xa4e24,UINT64_C(0xd53b4228),t->daif);
        U enabled=get(h,sp+0xc,4,0xa4e28);
        if(enabled&1){(void)thread_architecture(t,MAPPER_DAIFCLR,0xa4e30,1,0);t->daif&=~UINT64_C(64);}
        else{(void)thread_architecture(t,MAPPER_DAIFSET,0xa4e84,1,0);t->daif|=64;}
        restore_irq(t,get(h,sp+0x10,4,0xa4e88));
    }
    /* A52EC..FC restores this real factory's callee-saved values. */
    U factory_irq=get(h,sp+0x50,8,0xa52f0),thread=get(h,sp+0x68,8,0xa52ec);
    U scheduler_status=get(h,sp+0x40,8,0xa52f4);out->thread=thread;
    restore_irq(t,(uint32_t)factory_irq);
    if(thread==4)stop(h,0x9b5c8,102);
    U live=get(h,0xd9e28,8,0x9b5ac);
    if(live!=4&&!get(h,live+0x2a,1,0x9b5b8))(void)get(h,live+0x28,1,0x9b5d4);
    /* 9B6B4 -> A5120 ->968F4 releases the existing scheduler lock, then
     * 946C4 performs active IRQ-accounting's independent next timer query. */
    if(scheduler_status)stop(h,0x968f4,102);
    U lock=get(h,0x50ac34,4,0x968e0);put(h,0x50ac34,0,0,4,0x968ec);
    if((uint32_t)(lock-1)){
        if((get(h,0xb0380,1,0x946dc)&4)&&get(h,0x50ab18,8,0x946e8)){
            U timestamp=resume_accounting_ticks(s,0x946f8,0xa50d8,0xa50dc);
            timer_accounting_services services={s,resume_accounting_read,resume_accounting_write,
                resume_accounting_ticks,resume_accounting_disable,resume_accounting_external};
            thread_timer_accounting_end_internal(&services,timestamp);resume_phase(s,0,0);
        }
        (void)thread_architecture(t,MAPPER_DAIFCLR,0x94708,2,0);t->daif&=~UINT64_C(128);
    }
    out->value=thread;out->stop=0x9b5e0;out->daif=t->daif;out->returned=1;return 0;
}

int runtime_thread_irq_accounting_resume94644(const U registers[31],U sp,U daif,
    thread_read_fn read,thread_write_fn write,thread_backed_fn backed,
    mapper_action_fn architecture,void*opaque,thread_accounting_result*out)
{
    if(!out)return 1;
    memset(out,0,sizeof(*out));out->stop=0x94644;out->daif=daif;
    if(!registers||!read||!write||!backed||!architecture){out->status=104;return 104;}
    AccountingResume state={.out=out},*s=&state;Thread*t=&s->thread;Heap*h=&t->heap;
    t->daif=daif;t->architecture=architecture;t->architecture_opaque=opaque;
    h->read=read;h->write=write;h->backed=backed;h->out=&t->scratch;
    int error=setjmp(h->escape);
    if(error){out->stop=h->out->stop;out->missing=h->out->missing;
        out->width=h->out->missing_size;out->daif=t->daif;out->status=(unsigned)error;return error;}
    if(registers[30]!=0x94700||(daif&~UINT64_C(0x3c0)))stop(h,0x94700,102);
    U now=resume_ticks(s,registers[0],registers[30]);out->timestamp=now;
    timer_accounting_services services={s,resume_accounting_read,resume_accounting_write,
        resume_accounting_ticks,resume_accounting_disable,resume_accounting_external};
    out->accounting=get(h,0x50ab18,8,0xa57f0);
    thread_timer_accounting_end_internal(&services,now);resume_phase(s,0,0);
    (void)thread_architecture(t,MAPPER_DAIFCLR,0x94708,2,0);t->daif&=~UINT64_C(128);
    /* Restore the real946C8 frame, not a constructor or another Bus frame. */
    U return_pc=get(h,sp+0x18,8,0x9470c);out->thread=get(h,sp+8,8,0x94710);
    if(return_pc!=0x9b5e0)stop(h,return_pc,102);
    if(registers[27]&&(uint32_t)registers[21]>=(uint32_t)registers[20]){
        out->value=out->thread;out->stop=0x9b450;out->daif=t->daif;out->returned=1;return 0;
    }
    /* Actual9B5EC ->9B6C0 reads the incoming DAIF before disabling IRQs. */
    (void)thread_architecture(t,MAPPER_MRS,0x9b6d8,UINT64_C(0xd53b4237),t->daif);
    (void)resume_disable_irq(s);
    /* A complete request also needs scheduler state; the present input stops
     * earlier at its independent counter, preserving that native boundary. */
    out->stop=0x9b6e4;out->daif=t->daif;out->status=102;return 102;
}

int runtime_thread_request_resume94644(const U registers[31],U sp,U daif,
    thread_read_fn read,thread_write_fn write,thread_backed_fn backed,
    mapper_action_fn architecture,void*opaque,thread_accounting_result*out)
{
    if(!out)return 1;
    memset(out,0,sizeof(*out));out->stop=0x94644;out->daif=daif;
    if(!registers||!read||!write||!backed||!architecture){out->status=104;return 104;}
    AccountingResume state={.out=out},*s=&state;Thread*t=&s->thread;Heap*h=&t->heap;
    t->daif=daif;t->architecture=architecture;t->architecture_opaque=opaque;
    h->read=read;h->write=write;h->backed=backed;h->out=&t->scratch;
    int error=setjmp(h->escape);
    if(error){out->stop=h->out->stop;out->missing=h->out->missing;
        out->width=h->out->missing_size;out->daif=t->daif;out->status=(unsigned)error;return error;}
    if(registers[30]!=0x946a8||(daif&~UINT64_C(0x3c0)))stop(h,0x946a8,102);
    U now=resume_ticks(s,registers[0],registers[30]);out->timestamp=now;
    U object=get(h,0x50ab18,8,0x946a8);out->accounting=object;
    timer_accounting_services services={s,resume_accounting_read,resume_accounting_write,
        resume_accounting_ticks,resume_accounting_disable,resume_accounting_external};
    thread_timer_accounting_start_internal(&services,object,now);
    U return_pc=get(h,sp+0x18,8,0x946b0);
    if(return_pc!=0x9b6e0)stop(h,return_pc,102);
    /* registers[23] was produced by the previous stage's actual9B6D8 MRS.
     * The local94660 frame restores it unchanged; do not reread/replay MRS. */
    out->stop=request_after_disable(t,registers[23],&out->thread);
    out->daif=t->daif;return 0;
}
