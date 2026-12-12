#include "mmu_runtime_channel_objects.h"
#define runtime_object_registry_reference channel_objects_registry_internal
#define runtime_object_registry_allocate channel_objects_allocate_internal
#define object_registry_retained_heap_internal channel_objects_heap_internal
#include "mmu_runtime_object_registry.c"
#undef runtime_object_registry_reference
#undef runtime_object_registry_allocate
#undef object_registry_retained_heap_internal

typedef struct {
    ObjectRegistry state;object_registry_result base;channel_ipc_result*out;
    unsigned profile;service_table_invoke_fn invoke;void*opaque;
} ChannelObjects;
static void co_call(ChannelObjects*s,U pc,U target,const U*a,U mask,U ret)
{
    service_table_call*c=&s->out->pending;
    *c=(service_table_call){.pc=pc,.target=target,.defined_argument_mask=mask,.return_pc=ret};
    memcpy(c->arguments,a,sizeof(c->arguments));
    service_table_callee_result r={.stop=target,.missing=target,.daif=s->base.daif,.status=4};
    if(s->invoke)s->invoke(s->opaque,c,&r);
    s->base.daif=r.daif;
    if(r.status||!r.returned)or_stop(&s->state,r.status?r.status:4,r.stop,r.missing,r.width);
    memset(c,0,sizeof(*c));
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
static U co_constructor(ChannelObjects*s,const U*r)
{
    ObjectRegistry*t=&s->state;U object=r[0],count=r[7];
    or_named_base(t,object,r[1],r[2]);or_write(t,0x11864,object,8,0xd4460);
    if(!count)or_stop(t,4,0x11a14,0x11a14,0);
    or_write(t,0x11874,object+0x70,8,count);or_write(t,0x11878,object+0x48,8,0);
    U rows=co_calloc(s,count,0x60);or_write(t,0x11880,object+0x40,8,rows);
    if(!rows)or_stop(t,4,0x11910,0x291a4,0);
    U pool=or_read(t,0x11898,0x508760,8),resource=co_take(s,pool,0x118a0);
    or_write(t,0x118a4,object+0x50,8,resource);
    if(!resource)or_stop(t,4,0x11944,0x291a4,0);
    pool=or_read(t,0x118ac,0x508760,8);resource=co_take(s,pool,0x118bc);
    or_write(t,0x118c0,object+0x78,8,resource);
    if(!resource)or_stop(t,4,0x11978,0x291a4,0);
    U signal_pool=or_read(t,0x118d0,0x508798,8),a[8]={signal_pool};
    co_call(s,0x118d4,0x3751c,a,1,0x118d8);
    or_stop(t,4,0x118d8,0x118d8,0);return object;
}
int runtime_channel_objects_reference(const mapper_bus*bus,U entry,const U r[31],U sp,
    U ret,U daif,unsigned profile,service_table_invoke_fn invoke,void*opaque,channel_ipc_result*out)
{
    (void)sp;if(!out)return 4;memset(out,0,sizeof(*out));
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
