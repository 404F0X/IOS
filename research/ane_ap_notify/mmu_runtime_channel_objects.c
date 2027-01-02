#include "mmu_runtime_channel_objects.h"
#define runtime_object_registry_reference channel_objects_registry_internal
#define runtime_object_registry_allocate channel_objects_allocate_internal
#define object_registry_retained_heap_internal channel_objects_heap_internal
#include "mmu_runtime_object_registry.c"
#undef runtime_object_registry_reference
#undef runtime_object_registry_allocate
#undef object_registry_retained_heap_internal
/* Reuse the IRQ/accounting implementation, with private exports. */
#define runtime_environment_hook_reference channel_objects_hook_internal
#define environment_hook_timer_internal channel_objects_timer_internal
#define environment_hook_phase_internal channel_objects_phase_internal
#define environment_hook_accounting_start_internal channel_objects_accounting_start_internal
#define environment_hook_accounting_end_internal channel_objects_accounting_end_internal
#define get channel_objects_timer_get
#define put channel_objects_timer_put
#include "mmu_runtime_environment_hooks.c"
#undef get
#undef put
#undef runtime_environment_hook_reference
#undef environment_hook_timer_internal
#undef environment_hook_phase_internal
#undef environment_hook_accounting_start_internal
#undef environment_hook_accounting_end_internal
#include "mmu_runtime_sync.h"

typedef struct {
    ObjectRegistry state;object_registry_result base;channel_ipc_result*out;
    unsigned profile;service_table_invoke_fn invoke;void*opaque;
} ChannelObjects;
static U co_call(ChannelObjects*s,U pc,U target,const U*a,U mask,U ret)
{
    service_table_call*c=&s->out->pending;
    *c=(service_table_call){.pc=pc,.target=target,.defined_argument_mask=mask,.return_pc=ret};
    memcpy(c->arguments,a,sizeof(c->arguments));
    service_table_callee_result r={.stop=target,.missing=target,.daif=s->base.daif,.status=4};
    if(s->invoke)s->invoke(s->opaque,c,&r);
    s->base.daif=r.daif;
    if(r.status||!r.returned)or_stop(&s->state,r.status?r.status:4,r.stop,r.missing,r.width);
    memset(c,0,sizeof(*c));
    return r.value;
}
typedef struct {U destination,capacity,used;} COOutput;
static void co_emit(ChannelObjects*s,COOutput*out,unsigned byte)
{
    if(out->used>=out->capacity-1)return;
    if(byte)or_write(&s->state,0x9fee0,out->destination+out->used+1,1,0);
    or_write(&s->state,0x9fef0,out->destination+out->used,1,byte);
    out->used++;
}
/* The real formatter's %s and signed %d states, including the zero-width
 * parser and output callback. Unsupported conversion states stop at dispatch.
 * Its private conversion buffer/va_list are C locals, never target RAM. */
static U co_name(ChannelObjects*s,const U*r)
{
    ObjectRegistry*t=&s->state;U format=0xba944,args[3]={r[0]+0x18,r[2],r[3]},argument=0;
    COOutput output={r[1],0x20,0};or_write(t,0x9fea0,output.destination,1,0);
    U guard=or_read(t,0x9f8a0,0xd9cb0,8);
    for(;;){
        U ch=or_read(t,0x9f8cc,format,1);
        if(!ch)break;
        if(ch!='%'){co_emit(s,&output,(unsigned)ch);format++;continue;}
        format+=2;unsigned width=0,zero=0;
        for(;;){
            ch=or_read(t,0x9f8e8,format-1,1);
            if(!ch)goto finish;
            if(ch<0x23||ch>0x7a)or_stop(t,4,0x9fa30,ch,0);
            U branch=or_read(t,0x9f900,0xb427a+ch-0x23,1);
            if(ch>='0'&&ch<='9'){
                if(0x9f8c8+branch*4!=0x9f90c)or_stop(t,4,0x9f908,0x9f8c8+branch*4,0);
                if(ch=='0'&&!width)zero=1;else width=width*10+(unsigned)ch-'0';
                format++;continue;
            }
            if(argument>=3)or_stop(t,4,0x9fb34,argument,0);
            if(ch=='s'){
                if(0x9f8c8+branch*4!=0x9fb20)or_stop(t,4,0x9f908,0x9f8c8+branch*4,0);
                U source=args[argument++];if(!source)source=0xb4d9d;
                if(width)or_stop(t,4,0x9fb9c,width,0);
                for(;;){U c=or_read(t,0x9fcc0,source++,1);if(!c)break;co_emit(s,&output,(unsigned)c);}
            }else if(ch=='d'){
                if(0x9f8c8+branch*4!=0x9f9fc)or_stop(t,4,0x9f908,0x9f8c8+branch*4,0);
                int64_t signed_value=(int32_t)args[argument++];
                U value=signed_value<0?(U)(-signed_value):(U)signed_value;
                unsigned char digits[32];unsigned length=0;
                do{digits[length++]=(unsigned char)('0'+value%10);value/=10;}while(value);
                if(signed_value<0)digits[length++]='-';
                unsigned padding=width>length?width-length:0;
                if(zero&&signed_value<0){co_emit(s,&output,'-');length--;}
                while(padding--)co_emit(s,&output,zero?'0':' ');
                while(length)co_emit(s,&output,digits[--length]);
            }else or_stop(t,4,0x9f908,0x9f8c8+branch*4,0);
            break;
        }
    }
finish:
    if(or_read(t,0x9fd58,0xd9cb0,8)!=guard)or_stop(t,4,0x9fd70,0x93528,0);
    return r[1];
}
static U co_calloc(ChannelObjects*s,U count,U width)
{
    ObjectRegistry*t=&s->state;U heap=or_read(t,0x93c08,0x50a408,8),value=0;
    if(heap){
        U token=or_take(t,0x50a418);
        if(!width||count<=UINT64_MAX/width){
            U length=count*width;heap=or_read(t,0x93c38,0x50a408,8);
            t->out->heap.heap=heap;t->out->heap.allocation_size=length;
            value=allocate(&t->heap,heap,length);s->base.method_allocations++;s->base.allocations++;
            if(value){runtime_memory_result r;
                runtime_memory_fill(t->bus,value,0,length,0x93c5c,&r);
                s->out->reads+=r.reads;s->out->writes+=r.writes;s->out->actions+=r.actions;
                if(r.status||!r.returned)or_stop(t,r.status?r.status:4,r.stop,r.missing,r.width);
            }
        }
        or_drop(t,0x50a418,token);
    }
    if(!value){U a[8]={count,width};co_call(s,0x93ca4,0x9f688,a,3,0x11880);or_stop(t,4,0x11880,0x11880,0);}
    return value;
}
static U co_take(ChannelObjects*s,U pool,U ret)
{
    environment_pool_result r;
    runtime_environment_pool_take(s->state.bus,pool,ret,s->base.daif,s->profile,s->invoke,s->opaque,&r);
    s->out->reads+=r.reads;s->out->writes+=r.writes;s->out->actions+=r.actions;s->out->allocations+=r.allocations;
    s->base.daif=r.daif;
    if(r.status||!r.returned){s->out->pending=r.pending;or_stop(&s->state,r.status?r.status:4,r.stop,r.missing,r.width);}
    return r.resource;
}
static unsigned co_irq(ChannelObjects*s,int restore,unsigned enabled)
{
    typedef struct {EnvironmentHook hook;environment_hook_result result;unsigned token;} IRQ;
    IRQ*irq=calloc(1,sizeof(*irq));
    if(!irq)or_stop(&s->state,4,restore?0x946c4:0x94660,0,0);
    irq->result.daif=s->base.daif;
    irq->hook=(EnvironmentHook){.bus=s->state.bus,.out=&irq->result,.invoke=s->invoke,.opaque=s->opaque};
    if(!setjmp(irq->hook.escape)){
        if(restore)eh_restore(&irq->hook,enabled);else irq->token=eh_disable(&irq->hook);
    }
    environment_hook_result result=irq->result;unsigned token=irq->token;free(irq);
    s->out->reads+=result.reads;s->out->writes+=result.writes;s->out->actions+=result.actions;
    s->base.daif=result.daif;
    if(result.status){s->out->pending=result.pending;or_stop(&s->state,result.status,result.stop,result.missing,result.width);}
    return token;
}
/* 3751C is a counted SignalPool reservation, not a pointer-returning dequeue. */
static U co_signal(ChannelObjects*s,U pool)
{
    ObjectRegistry*t=&s->state;unsigned token=co_irq(s,0,0);
    U available=or_read(t,0x37530,pool+0x48,8);
    if(available){
        U capacity=or_read(t,0x37538,pool+0x40,8),next=available-1;
        U issued=or_read(t,0x37540,pool+0x50,8),peak=or_read(t,0x37540,pool+0x58,8);
        U used=capacity-next;if(peak>used)used=peak;
        or_write(t,0x37550,pool+0x58,8,used);
        or_write(t,0x37558,pool+0x48,8,next);or_write(t,0x37558,pool+0x50,8,issued+1);
    }
    (void)co_irq(s,1,token);return available!=0;
}
static U co_base_tail(ChannelObjects*s,U object,U pool_address)
{
    ObjectRegistry*t=&s->state;
    U pool=or_read(t,0x11898,pool_address,8),resource=co_take(s,pool,0x118a0);
    or_write(t,0x118a4,object+0x50,8,resource);
    if(!resource)or_stop(t,4,0x11944,0x291a4,0);
    pool=or_read(t,0x118ac,pool_address,8);resource=co_take(s,pool,0x118bc);
    or_write(t,0x118c0,object+0x78,8,resource);
    if(!resource)or_stop(t,4,0x11978,0x291a4,0);
    U signal_pool=or_read(t,0x118d0,0x508798,8);
    if(!co_signal(s,signal_pool))or_stop(t,4,0x119ac,0x291a4,0);
    pool=or_read(t,0x118dc,pool_address,8);or_write(t,0x118e4,object+0x98,8,0);
    resource=co_take(s,pool,0x118f0);or_write(t,0x118f4,object+0x88,8,resource);
    if(!resource)or_stop(t,4,0x119e0,0x291a4,0);
    return object;
}
static U co_base(ChannelObjects*s,const U*r,U count)
{
    ObjectRegistry*t=&s->state;U object=r[0];
    or_named_base(t,object,r[1],r[2]);or_write(t,0x11864,object,8,0xd4460);
    if(!count)or_stop(t,4,0x11a14,0x11a14,0);
    or_write(t,0x11874,object+0x70,8,count);or_write(t,0x11878,object+0x48,8,0);
    U rows=co_calloc(s,count,0x60);or_write(t,0x11880,object+0x40,8,rows);
    if(!rows)or_stop(t,4,0x11910,0x291a4,0);
    return co_base_tail(s,object,0x508760);
}
static void co_string(ChannelObjects*s,U destination,U source,U bound)
{
    if(!source)return;
    U i=0;
    while(i<bound){U byte=or_read(&s->state,0x5538,source+i,1);
        or_write(&s->state,0x553c,destination+i,1,byte);i++;if(!byte)break;}
    U remaining=bound-i;
    if(remaining>=32)or_stop(&s->state,4,0x5580,remaining,0);
    U words=remaining&~UINT64_C(7);
    for(U j=0;j<words;j+=8)or_write(&s->state,0x5644,destination+i+j,8,0);
    for(U j=words;j<remaining;j++)or_write(&s->state,0x5664,destination+i+j,1,0);
}
static U co_flush(ChannelObjects*s,U buffer,U length)
{
    ObjectRegistry*t=&s->state;
    if(!buffer)or_stop(t,4,0x6200,0x291a4,0);
    /* Actual61E8 ->95974, including its first real state reads. A nonzero
     * cache state must enter its real maintenance helper, never a success. */
    if(or_read(t,0x95978,0xd9d70,4)){
        U threshold=or_read(t,0x95984,0xd9d68,8),a[8]={buffer,length};
        if(threshold<=length)(void)co_call(s,0x959a8,0xa53b8,a,3,0x61ec);
        else{
            a[4]=or_read(t,0x95994,0xd9d78,4);a[3]=0;a[2]=1;
            (void)co_call(s,0x959a0,0x959ac,a,0x1f,0x61ec);
        }
    }
    return buffer;
}
static U co_buffer(ChannelObjects*s,U flags,U buffer,U count,U callback,U context)
{
    ObjectRegistry*t=&s->state;U target=or_read(t,0x3c098,0x50be48,8),object;
    if(target==0x7b24||target==0x93bec)object=co_calloc(s,1,0x30);
    else{U a[8]={1,0x30};object=co_call(s,0x3c09c,target,a,3,0x3c0a0);}
    if(!object)return 0;
    or_write(t,0x3c0ac,object,8,callback);or_write(t,0x3c0ac,object+8,8,context);
    or_write(t,0x3c0b0,object+0x10,4,flags);or_write(t,0x3c0b0,object+0x14,4,count);
    or_write(t,0x3c0b4,object+0x18,8,buffer);or_write(t,0x3c0b8,object+0x28,8,0);
    U state=UINT64_C(0xffffffff00000000);
    if(flags&1){
        state=UINT32_MAX;
        if((int32_t)count>=1){
            uint32_t i=0;
            for(;;){
                U mode=(U)(int64_t)(int32_t)or_read(t,0x3c0e8,object+0x10,4);
                or_write(t,0x3c0ec,buffer+8,8,0);or_write(t,0x3c0ec,buffer+0x10,8,0);
                or_write(t,0x3c0f0,buffer,8,mode);
                target=or_read(t,0x3c0f4,0x50be60,8);
                if(target==0x61d0)(void)co_flush(s,buffer,0x40);
                else if(target){U a[8]={buffer,0x40};(void)co_call(s,0x3c104,target,a,3,0x3c108);}
                uint32_t n=(uint32_t)or_read(t,0x3c0d4,object+0x14,4);
                i++;buffer+=0x40;if((int32_t)i>=(int32_t)n)break;
            }
        }
    }
    or_write(t,0x3c10c,object+0x20,8,state);return object;
}
static U co_row(ChannelObjects*s,U object,U index,U name,U mode,U buffer,U count)
{
    ObjectRegistry*t=&s->state;U offset=index*0x60,rows=or_read(t,0x11bc8,object+0x40,8);
    if(or_read(t,0x11bd4,rows+offset+0x30,8))or_stop(t,4,0x11cb0,0x291a4,0);
    U alignment=or_read(t,0x11be8,0x508710,8);
    if((alignment-1)&buffer)or_stop(t,4,0x11cd8,0x291a4,0);
    if(!count)or_stop(t,4,0x11d00,0x291a4,0);
    co_string(s,rows+offset,name,0x20);
    rows=or_read(t,0x11c1c,object+0x40,8);
    U callback=or_read(t,0x11c28,object+0x60,8),context=or_read(t,0x11c28,object+0x68,8);
    U flags=(uint32_t)mode==2?3:(uint32_t)mode==1;
    or_write(t,0x11c44,rows+offset+0x28,4,mode);or_write(t,0x11c48,rows+offset+0x2c,1,0);
    or_write(t,0x11c4c,rows+offset+0x20,8,count);
    U value=co_buffer(s,flags,buffer,count,callback,context);
    rows=or_read(t,0x11c54,object+0x40,8);or_write(t,0x11c5c,rows+offset+0x30,8,value);
    if(!value)or_stop(t,4,0x11c7c,0x291a4,0);
    return value;
}
static U co_thread(ChannelObjects*s,U object,U priority,U tag)
{
    ObjectRegistry*t=&s->state;or_write(t,0x11d64,object+0x84,4,tag);
    U pool=or_read(t,0x11d68,0x508760,8),resource=co_take(s,pool,0x11d70);
    or_write(t,0x11d74,object+0x58,8,resource);if(!resource)or_stop(t,4,0x11df8,0x291a4,0);
    U tasks=or_read(t,0x11da0,0x5087a0,8),a[8]={tasks,object+0x18,(U)(int64_t)(int32_t)priority,0x180,0x11f2c,object,1};
    U thread=co_call(s,0x11da4,0x38268,a,0x7f,0x11da8);
    or_write(t,0x11da8,object+0x48,8,thread);if(!thread)or_stop(t,4,0x11e2c,0x291a4,0);
    resource=or_read(t,0x11db0,object+0x50,8);or_write(t,0x11db4,object+0x80,4,priority);
    if(!resource)or_stop(t,4,0x11e60,0x291a4,0);
    U wait[8]={resource};U status=co_call(s,0x11dbc,0x9ab1c,wait,1,0x11dc0);
    if((uint32_t)status)or_stop(t,4,0x11dc4,0x291a4,0);
    resource=or_read(t,0x11e94,object+0x58,8);if(!resource)or_stop(t,4,0x11ec4,0x291a4,0);
    runtime_sync_result result;runtime_sync_reference(t->bus,resource,0x11ea0,s->base.daif,s->profile,&result);
    s->out->reads+=result.reads;s->out->writes+=result.writes;s->base.daif=result.daif;
    if(result.status||!result.returned)or_stop(t,result.status?result.status:4,result.stop,result.missing,result.width);
    if((uint32_t)result.value&&(uint32_t)result.value!=0x20001)or_stop(t,4,0x11ef8,0x291a4,0);
    return result.value;
}
static U co_enable(ChannelObjects*s,U object)
{
    ObjectRegistry*t=&s->state;U tag=or_read(t,0x12408,object+0x84,4);
    if((uint32_t)tag==UINT32_MAX)return object;
    U controller=or_read(t,0x1241c,0x5085d8,8),vt=or_read(t,0x12420,controller,8);
    U target=or_read(t,0x12424,vt+0x30,8),a[8]={controller,tag};
    return co_call(s,0x12428,target,a,3,0x6b60);
}
static U co_derived_tail(ChannelObjects*s,U object,U count,U table,U priority,U variant,U tag)
{
    ObjectRegistry*t=&s->state;or_write(t,0x6ae8,object+0xa0,4,tag);or_write(t,0x6af8,object,8,0xd40e8);
    or_write(t,0x11ba4,object+0x60,8,0x6b78);or_write(t,0x11ba4,object+0x68,8,object);
    for(U i=0;i<count;i++,table+=0x20){
        U name=or_read(t,0x6b0c,table,8),mode=or_read(t,0x6b18,table+8,4);
        U buffer=or_read(t,0x6b1c,table+0x10,8),n=(U)(int64_t)(int32_t)or_read(t,0x6b20,table+0x18,4);
        (void)co_row(s,object,i,name,mode,buffer,n);
    }
    U n=or_read(t,0x6b38,object+0xa0,4);
    (void)co_thread(s,object,priority,(uint32_t)(n+(variant?UINT32_MAX:0x70)));
    (void)co_enable(s,object);return object;
}
static U co_constructor(ChannelObjects*s,const U*r)
{
    U object=co_base(s,r,r[7]);
    return co_derived_tail(s,object,r[7],r[6],r[3],r[4],r[5]);
}
int runtime_channel_objects_reference(const mapper_bus*bus,U entry,const U r[31],U sp,
    U ret,U daif,unsigned profile,service_table_invoke_fn invoke,void*opaque,channel_ipc_result*out)
{
    if(!out)return 4;
    memset(out,0,sizeof(*out));
    ChannelObjects*s=calloc(1,sizeof(*s));if(!s){out->status=4;out->stop=entry;return 4;}
    s->out=out;s->profile=profile;s->invoke=invoke;s->opaque=opaque;s->base.daif=daif;
    s->state=(ObjectRegistry){.bus=bus,.out=&s->base,.invoke=invoke,.opaque=opaque};
    s->state.heap=(Heap){.read=or_heap_read,.write=or_heap_write,.backed=or_backed,.out=&s->base.heap};
    ObjectRegistry*previous=object_registry_active;object_registry_active=&s->state;
    if(!setjmp(s->state.escape)){
        int error=setjmp(s->state.heap.escape);
        if(error)or_stop(&s->state,error==100?1:4,s->base.heap.stop,s->base.heap.missing,s->base.heap.missing_size);
        if(!bus||!r||profile!=1)or_stop(&s->state,4,entry,entry,0);
        if(entry==0x32c7c)out->value=co_name(s,r);
        else if(entry==0x6be0||entry==0x6aac)out->value=co_constructor(s,r);
        else if(entry==0x11840)out->value=co_base(s,r,r[3]);
        else if(entry==0x3751c)out->value=co_signal(s,r[0]);
        else if(entry==0x11898){
            U object=co_base_tail(s,r[19],r[20]);
            /* This is the actual escaped 11840 save of 6AAC's priority. */
            U priority=or_read(&s->state,0x11904,sp+0x10,8);
            out->value=co_derived_tail(s,object,r[21],r[24],priority,r[22],r[23]);
        }
        else if(entry==0x6ae0)out->value=co_derived_tail(s,r[0],r[21],r[24],r[20],r[22],r[23]);
        else if(entry==0x11ba4){or_write(&s->state,entry,r[0]+0x60,8,r[1]);or_write(&s->state,entry,r[0]+0x68,8,r[2]);out->value=r[0];}
        else if(entry==0x11bac)out->value=co_row(s,r[0],r[1],r[2],r[3],r[4],r[5]);
        else if(entry==0x3c058)out->value=co_buffer(s,r[0],r[1],r[2],r[3],r[4]);
        else if(entry==0x11d3c)out->value=co_thread(s,r[0],r[1],r[2]);
        else if(entry==0x12408)out->value=co_enable(s,r[0]);
        else if(entry==0x6f5c){
            U a[31]={r[28],r[0],r[21]};
            a[3]=or_read(&s->state,0x6f5c,sp+0x2c,4);
            a[4]=or_read(&s->state,0x6f68,sp+0x3c,4);a[5]=r[26];
            a[6]=or_read(&s->state,0x6f74,sp+0x40,8);a[7]=(U)(int64_t)(int32_t)r[19];
            out->value=co_constructor(s,a);
        }
        else or_stop(&s->state,4,entry,entry,0);
        out->stop=ret;out->returned=1;
    }
    object_registry_active=previous;
    out->reads+=s->base.reads;out->writes+=s->base.writes;out->actions+=s->base.actions;
    out->allocations+=s->base.allocations;out->daif=s->base.daif;
    if(s->base.status){out->status=s->base.status;out->stop=s->base.stop;out->missing=s->base.missing;out->width=s->base.width;
        if(s->base.pending.target)out->pending=s->base.pending;}
    free(s);return(int)out->status;
}
