#include "mmu_runtime_channel_task_publish.h"
#define runtime_thread_factory_options_reference publish_retained_option_factory
#include "mmu_runtime_thread_factory.c"
#undef runtime_thread_factory_options_reference

static U publish_priority(Pools*s,AccountingResume*r,U receiver,U priority)
{
    Thread*t=&r->thread;Heap*h=&t->heap;
    U id=get(h,receiver+0x10,8,0x9bc4c);
    (void)get(h,0xd9e28,8,0x9bc50);
    U lock=ep_factory_spin_take(r,0x50a5a0);
    U capacity=get(h,0x50ae18,4,0x9bf4c),thread=0;
    if(capacity>id){U table=get(h,0x50ae10,8,0x9bf5c);thread=get(h,table+id*8,8,0x9bf60);}
    ep_factory_spin_drop(r,0x50a5a0,lock);
    if(!thread)return UINT32_C(0x80000001);
    U branch=0x9bc74+(int32_t)get(h,0x9bef0,4,0x9bc78);
    if(branch!=0x9bc88)ep_stop(s,4,0x9bc84,branch,0);
    if(priority-1>=62)return UINT32_C(0x80000001);
    U old=get(h,thread+0x29,1,0x9bf98);
    if(old==priority)return 0;
    U token=ep_factory_spin_take(r,0x50ac34);
    U previous=get(h,thread+0x28,1,0x9bfb0);
    put(h,thread+0x29,priority,0,1,0x9bfb8);
    U effective=get(h,thread+0x29,1,0x9b9e8),link=0xd9e08;
    for(;;){
        U node=get(h,link,8,0x9b9f8);if(!node)break;link=node;
        U owner=get(h,node+0x18,8,0x9ba00);owner=get(h,owner,8,0x9ba04)&~UINT64_C(3);
        if(owner==thread){U inherited=get(h,node+0x28,1,0x9ba1c);if(inherited>effective)effective=inherited;}
    }
    put(h,thread+0x28,effective,0,1,0x9ba34);
    U mode=get(h,thread+0x2a,1,0x9bfc0);
    if(!mode){
        U next=get(h,thread,8,0x9ba40),tail=get(h,thread+8,8,0x9ba40);
        U old_head=0x50a5b8+16*(uint32_t)previous;
        if(next){put(h,next+8,tail,0,8,0x9ba50);tail=get(h,thread+8,8,0x9ba54);}
        else put(h,old_head+8,tail,0,8,0x9ba68);
        put(h,tail,next,0,8,0x9ba6c);
        if(!get(h,old_head,8,0x9ba74)){
            U mask=get(h,0x50a5a8,8,0x9ba80);
            put(h,0x50a5a8,mask&~(UINT64_C(1)<<(previous&63)),0,8,0x9ba90);
        }
        U count=get(h,0x50a5b0,4,0x9ba98);put(h,0x50a5b0,(uint32_t)(count-1),0,4,0x9baa0);
        U head=0x50a5b8+16*(uint32_t)effective;tail=get(h,head+8,8,0x9b67c);
        put(h,thread,0,tail,16,0x9b684);put(h,tail,thread,0,8,0x9b688);
        put(h,head+8,thread,0,8,0x9b68c);
        U mask=get(h,0x50a5a8,8,0x9b694);
        put(h,0x50a5a8,mask|(UINT64_C(1)<<(effective&63)),0,8,0x9b69c);
        count=get(h,0x50a5b0,4,0x9b6a4);put(h,0x50a5b0,(uint32_t)(count+1),0,4,0x9b6ac);
        mode=get(h,thread+0x2a,1,0x9bfe4);
    }
    if(mode==3){U args[4]={thread};(void)ep_call(s,0x9bff4,0x9b030,args,1,0x9bff8);}
    ep_factory_spin_drop(r,0x50ac34,token);
    ep_factory_request(s,r);
    return 0;
}

static U publish_body(Pools*s,const U registers[31],U sp)
{
    typedef struct {AccountingResume resume;thread_accounting_result result;} Publication;
    Publication*f=calloc(1,sizeof(*f));if(!f)ep_stop(s,4,0x38644,0,0);
    s->factory_storage=f;AccountingResume*r=&f->resume;r->out=&f->result;
    Thread*t=&r->thread;Heap*h=&t->heap;t->daif=s->out->daif;
    t->architecture=ep_thread_action;t->architecture_opaque=s;
    h->read=ep_thread_read;h->write=ep_thread_write;h->backed=ep_thread_backed;h->out=&t->scratch;
    int error=setjmp(h->escape);
    if(error){s->out->daif=t->daif;ep_stop(s,error==100?1:error==104||error==103?3:4,
        h->out->stop,error==103?UINT64_C(0xd53be028):h->out->missing,h->out->missing_size);}
    U thread=registers[0],row=registers[28];s->out->value=thread;s->out->resource=row;
    if(!thread)ep_stop(s,4,0x386a0,0x291a4,0);
    put(h,row+0x48,thread,0,8,0x3864c);
    U id=get(h,thread+0x10,8,0x9c024);put(h,row+0x50,id,0,8,0x38654);
    U pool=get(h,0x5087a0,8,0x38660);
    if(get(h,pool+0x54,1,0x38838)){
        U args[4]={pool,registers[26],0};(void)ep_call(s,0x38668,0x38820,args,7,0x3866c);
    }
    thread=get(h,row+0x48,8,0x3866c);U priority=get(h,row+0x28,8,0x38674);
    (void)publish_priority(s,r,thread,priority);
    U semaphore=get(h,row+0x70,8,0x3867c);if(!semaphore)ep_stop(s,4,0x389c0,0x291a4,0);
    ep_post(s,semaphore,0x389a8);
    U saved_guard=get(h,sp+0x38,8,0x38688),guard=get(h,0xd9cb0,8,0x38690);
    if(saved_guard!=guard)ep_stop(s,4,0x3869c,0x93528,0);
    s->out->daif=t->daif;return registers[0];
}

int runtime_channel_task_publish_reference(const mapper_bus*bus,const U registers[31],U sp,
    U daif,unsigned profile,service_table_invoke_fn invoke,void*opaque,environment_pool_result*out)
{
    if(!out)return 4;
    memset(out,0,sizeof(*out));out->daif=daif;
    Pools*s=calloc(1,sizeof(*s));if(!s){out->status=4;out->stop=0x38644;return 4;}
    *s=(Pools){.bus=bus,.out=out,.invoke=invoke,.opaque=opaque,.profile=profile};
    Pools*previous=environment_active;environment_active=s;
    if(!setjmp(s->escape)){
        if(!bus||!registers||profile!=1)ep_stop(s,4,0x38644,0x38644,0);
        out->value=publish_body(s,registers,sp);
        out->stop=ep_read(s,0x38394,sp+0xb8,8);out->returned=1;
    }
    environment_active=previous;free(s->factory_storage);free(s);return(int)out->status;
}
