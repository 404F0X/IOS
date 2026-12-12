/* Reuse the retained thread/heap/IRQ/context algorithms and preserve their
 * exact writers; this variant restores9B224 parallel option lists. */
#include "mmu_runtime_thread_factory.h"
#define runtime_environment_pool_reference option_factory_retained_pool_reference
#define runtime_environment_pool_take option_factory_retained_pool_take
#define environment_retained_thread_reference option_factory_thread_reference
#define environment_retained_thread_factory option_factory_thread_factory
#define environment_retained_thread_factory_arch option_factory_thread_factory_arch
#define environment_retained_thread_control option_factory_thread_control
#define environment_retained_thread_reserve option_factory_thread_reserve
#define environment_retained_thread_accounting option_factory_thread_accounting
#define environment_retained_thread_irq_accounting option_factory_thread_irq_accounting
#define environment_retained_thread_request option_factory_thread_request
#define environment_retained_thread_heap option_factory_thread_heap
#include "mmu_runtime_environment_pools.c"
#undef environment_retained_thread_reference
#undef environment_retained_thread_factory
#undef environment_retained_thread_factory_arch
#undef environment_retained_thread_control
#undef environment_retained_thread_reserve
#undef environment_retained_thread_accounting
#undef environment_retained_thread_irq_accounting
#undef environment_retained_thread_request
#undef environment_retained_thread_heap
#undef runtime_environment_pool_reference
#undef runtime_environment_pool_take

static U option_factory(Pools*s,const U args[8],U incoming_sp,U ret)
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
        U ready_initialized=get(h,0x50a5a4,1,0x9b3d0);
        U values=get(h,incoming_sp,8,0x9b3d4);
        if(!ready_initialized){
            for(U offset=0;offset<0x400;offset+=16)put(h,0x50a5b8+offset,0,0x50a5b8+offset,16,0x9b610);
            put(h,0x50a5a4,1,0,1,0x9b61c);}
        U registry=take_lock(h,0x50a9c8);uint32_t capacity=(uint32_t)get(h,0x50ae18,4,0x9b3ec);
        U table=get(h,0x50ae10,8,0x9b3f0),id=0;
        while(id<capacity&&get(h,table+id*8,8,0x9b404))id++;
        if(id==capacity)ep_stop(s,4,0x9b420,0x9b170,0);
        put(h,table+id*8,thread,0,8,0x9b468);put(h,thread+0x10,id,0,8,0x9b46c);drop_lock(h,0x50a9c8,registry);
        U ready=ep_factory_spin_take(r,0x50ac34);
        /* Actual9B490..9B52C option dispatch, not the empty9B200 ABI. */
        U kinds=args[7];
        for(U count=(uint32_t)args[6];count;count--,kinds+=4,values+=8){
            uint32_t kind=(uint32_t)get(h,kinds,4,0x9b490);
            uint32_t selector=kind-6;if(selector>8)continue;
            U value=get(h,values,8,0x9b4a0);
            uint32_t displacement=(uint32_t)get(h,0x9b624+selector*4,4,0x9b4a8);
            U branch=0x9b4a4+(int32_t)displacement;
            if(branch==0x9b4b4){
                if(value>1)ep_stop(s,4,0x9b430,0x9f7ac,0);
                put(h,thread+0x2a,value,0,1,0x9b4bc);
            }else if(branch==0x9b4c4){
                if(value>=1&&value<=2)put(h,thread+0x2b,value,0,1,0x9b4d0);
            }else if(branch==0x9b4d8){
                U first=get(h,value,8,0x9b4d8),second=get(h,value+8,8,0x9b4d8);
                put(h,thread+0x90,first,second,16,0x9b4dc);
            }else if(branch==0x9b4e4){
                if(value<=1){U flags=get(h,thread+0x30,4,value?0x9b514:0x9b4f0);
                    put(h,thread+0x30,value?flags|1:flags&~UINT64_C(1),0,4,0x9b51c);}
            }else if(branch==0x9b4fc){
                U call[4]={thread,get(h,value,2,0x9b4fc),get(h,value+8,8,0x9b500)};
                U status=ep_call(s,0x9b508,0x9c4bc,call,7,0x9b50c);
                if(status)ep_stop(s,4,0x9b430,0x9f7ac,0);
            }else if(branch!=0x9b520)ep_stop(s,4,0x9b4b0,branch,0);
        }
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
int runtime_thread_factory_options_reference(const mapper_bus*bus,const U args[8],U sp,U ret,
    U daif,unsigned profile,service_table_invoke_fn invoke,void*opaque,environment_pool_result*out)
{
    if(!out)return 4;
    memset(out,0,sizeof(*out));out->daif=daif;
    Pools*s=calloc(1,sizeof(*s));if(!s){out->status=4;out->stop=0x9b224;return 4;}
    *s=(Pools){.bus=bus,.out=out,.invoke=invoke,.opaque=opaque,.profile=profile};
    Pools*previous=environment_active;environment_active=s;
    if(!setjmp(s->escape)){
        if(!bus||!args||profile!=1)ep_stop(s,4,0x9b224,0x9b224,0);
        out->value=option_factory(s,args,sp,ret);out->stop=ret;out->returned=1;
    }
    environment_active=previous;free(s->factory_storage);free(s);return(int)out->status;
}
