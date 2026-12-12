#include "mmu_runtime_object_registry.h"
#include <stdlib.h>
/* Pass the actual get/put PC to the existing boundary-tag algorithm without
 * adding probe reads. Backing failures belong to the supplied current Bus. */
static _Thread_local mapper_word object_registry_heap_pc;
#define runtime_heap_reference object_registry_retained_heap_internal
#define read(address,width) read((object_registry_heap_pc=pc,(address)),width)
#define write(address,low,high,width) write((object_registry_heap_pc=pc,(address)),low,high,width)
#include "mmu_runtime_heap.c"
#undef write
#undef read
#undef runtime_heap_reference

typedef struct {
    const mapper_bus *bus;object_registry_result *out;
    service_table_invoke_fn invoke;void *opaque;Heap heap;jmp_buf escape;
} ObjectRegistry;
static _Thread_local ObjectRegistry *object_registry_active;
static void or_stop(ObjectRegistry*s,unsigned status,U pc,U missing,U width)
{s->out->status=status;s->out->stop=pc;s->out->missing=missing;s->out->width=width;longjmp(s->escape,1);}
static U or_read(ObjectRegistry*s,U pc,U address,unsigned width)
{
    U value=0;
    if(!s->bus||!s->bus->read||!s->bus->read(s->bus->opaque,pc,address,width,&value))or_stop(s,1,pc,address,width);
    s->out->reads++;return width<8?value&((UINT64_C(1)<<(width*8))-1):value;
}
static void or_write(ObjectRegistry*s,U pc,U address,unsigned width,U value)
{
    if(width<8)value&=(UINT64_C(1)<<(width*8))-1;
    if(!s->bus||!s->bus->write||!s->bus->write(s->bus->opaque,pc,address,width,value))or_stop(s,2,pc,address,width);
    s->out->writes++;
}
static U or_take(ObjectRegistry*s,U lock)
{
    U owner=or_read(s,0x9bae4,0xd9e28,8),old=or_read(s,0x9bae8,lock,8),expected=old&3;
    U observed=or_read(s,0x9baf8,lock,8);
    if(observed==expected){or_write(s,0x9baf8,lock,8,owner|expected);return 0;}
    return (or_read(s,0x9bb08,lock,8)&~UINT64_C(3))==owner?0x20002:UINT32_C(0x80000006);
}
static void or_drop(ObjectRegistry*s,U lock,U token)
{
    if((uint32_t)token)return;
    U old=or_read(s,0x9b964,lock,8),owner=or_read(s,0x9b96c,0xd9e28,8),next=old&2;
    if(or_read(s,0x9b97c,lock,8)!=(next|owner))or_stop(s,4,0x9b98c,0xa5954,0);
    or_write(s,0x9b97c,lock,8,next);
}
static int or_backed(U address,unsigned width){(void)address;(void)width;return 1;}
static U or_heap_read(U address,unsigned width)
{return or_read(object_registry_active,object_registry_heap_pc,address,width);}
static void or_heap_write(U address,U low,U high,unsigned width)
{
    for(unsigned i=0;i<width;i+=8){unsigned n=width-i;if(n>8)n=8;
        or_write(object_registry_active,object_registry_heap_pc,address+i,n,i?high:low);}
}
static U or_runtime_malloc(ObjectRegistry*s,U request)
{
    U guard=or_read(s,0x9f328,0xd9cb0,8),token=or_take(s,0x50ac70);
    U heap=or_read(s,0x9f33c,0x50ae20,8);
    if(!heap)or_stop(s,4,0x9f388,0x9f300,0);
    if(or_read(s,0x9f360,0xd9cb0,8)!=guard)or_stop(s,4,0x9f428,0x93528,0);
    heap=or_read(s,0x9f4bc,0x50ae20,8);s->out->heap.heap=heap;s->out->heap.allocation_size=request;
    U value=allocate(&s->heap,heap,request);or_drop(s,0x50ac70,token);
    s->out->runtime_allocations++;return value;
}
static U or_malloc(ObjectRegistry*s,U entry,U request)
{
    U value;
    if(entry==0x940b4||entry==0x93ac8){
        U heap=or_read(s,entry==0x940b4?0x940cc:0x93ae0,0x50a408,8);value=0;
        if(heap){
            U token=or_take(s,0x50a418);
            heap=or_read(s,entry==0x940b4?0x940e0:0x93af4,0x50a408,8);
            s->out->heap.heap=heap;s->out->heap.allocation_size=request;
            value=allocate(&s->heap,heap,request);or_drop(s,0x50a418,token);
            s->out->method_allocations++;
        }
        if(!value)value=or_runtime_malloc(s,request);
    }else if(entry==0x9f4a0)value=or_runtime_malloc(s,request);
    else{or_stop(s,4,entry,entry,0);value=0;}
    s->out->heap.allocation=value;s->out->allocations++;return value;
}
static U or_aligned_runtime(ObjectRegistry*s,U alignment,U request)
{
    if(!alignment||(alignment&(alignment-1)))return 0;
    U guard=or_read(s,0x9f328,0xd9cb0,8),token=or_take(s,0x50ac70);
    U heap=or_read(s,0x9f33c,0x50ae20,8),value=0,extra=0;
    if(!heap)or_stop(s,4,0x9f388,0x9f300,0);
    if(or_read(s,0x9f360,0xd9cb0,8)!=guard)or_stop(s,4,0x9f428,0x93528,0);
    if(alignment>=9){if(request>UINT64_MAX-15-alignment)goto done;extra=alignment+15;}
    heap=or_read(s,0x9f764,0x50ae20,8);s->out->heap.heap=heap;s->out->heap.allocation_size=request+extra;
    value=allocate(&s->heap,heap,request+extra);s->out->runtime_allocations++;
    if(extra&&value){
        U aligned=(value+extra)&(0-alignment);
        or_write(s,0x9f790,aligned-16,8,value);or_write(s,0x9f790,aligned-8,8,UINT32_C(0xab5c155a));value=aligned;
    }
done:or_drop(s,0x50ac70,token);return value;
}
static U or_aligned(ObjectRegistry*s,U alignment,U request)
{
    U heap=or_read(s,0x93cc4,0x50a408,8),value=0;
    if(alignment&&!(alignment&(alignment-1))&&heap){
        U token=or_take(s,0x50a418),extra=0;
        if(alignment>=9){
            if(request>UINT64_MAX-15-alignment){or_drop(s,0x50a418,0);goto fallback;}
            extra=alignment+15;
        }
        heap=or_read(s,extra?0x93d38:0x93d1c,0x50a408,8);
        s->out->heap.heap=heap;s->out->heap.allocation_size=request+extra;
        value=allocate(&s->heap,heap,request+extra);s->out->method_allocations++;
        if(extra&&value){
            U aligned=(value+extra)&(0-alignment);
            or_write(s,0x93d64,aligned-16,8,value);or_write(s,0x93d64,aligned-8,8,UINT32_C(0xab5c155a));value=aligned;
        }
        or_drop(s,0x50a418,token);
    }
fallback:
    if(!value)value=or_aligned_runtime(s,alignment,request);
    s->out->heap.allocation=value;s->out->allocations++;return value;
}
static void or_hook(ObjectRegistry*s,U pc,U target,U argument,U return_pc)
{
    service_table_call*c=&s->out->pending;memset(c,0,sizeof(*c));
    c->pc=pc;c->target=target;c->arguments[0]=argument;c->defined_argument_mask=1;c->return_pc=return_pc;
    service_table_callee_result r={.stop=target,.daif=s->out->daif,.status=4};
    if(!s->invoke||!s->invoke(s->opaque,c,&r)||!r.returned||r.status){
        s->out->daif=r.daif;or_stop(s,r.status?r.status:4,r.stop,r.missing,r.width);}
    s->out->daif=r.daif;memset(c,0,sizeof(*c));
}
static U or_registry(ObjectRegistry*s,U object,U receiver,U parent)
{
    or_write(s,0x32e24,object+8,4,0);or_write(s,0x32e30,object,8,0xd4eb8);
    U first=!(or_read(s,0xbc64,0x50858c,1)&1);
    if(first){
        or_write(s,0xbc78,0x50858c,1,1);
        or_write(s,0x32e50,0x508728,8,0);or_write(s,0x32e54,0x508730,8,0);
        or_write(s,0x32e58,0x508738,8,0);or_write(s,0x32e5c,0x508740,8,0);
    }else{
        U hook=or_read(s,0x32e64,0x508730,8);
        if(hook)or_hook(s,0x32e70,hook,or_read(s,0x32e6c,0x508740,8),0x32e74);
    }
    if(!parent){
        parent=or_read(s,0x32e78,0x508728,8);
        if(!parent){
            parent=or_malloc(s,0x940b4,0x30);
            or_write(s,0x32e90,parent+8,4,0);or_write(s,0x32e94,parent,8,0xd4eb8);
            for(unsigned i=0;i<4;i++)or_write(s,0x32e98,parent+0x10+8*i,8,0);
            or_write(s,0x32e9c,0x508728,8,parent);
        }
    }
    s->out->parent_registry=parent;
    or_write(s,0x32ea4,object+0x10,8,parent);
    U node=or_malloc(s,0x93ac8,0x10);s->out->node=node;
    if(node){
        U head=or_read(s,0x32eb0,parent+0x20,8),count=or_read(s,0x32eb0,parent+0x28,8);
        or_write(s,0x32eb4,node,8,object);or_write(s,0x32eb4,node+8,8,head);
        or_write(s,0x32ebc,parent+0x20,8,node);or_write(s,0x32ebc,parent+0x28,8,count+1);
    }
    U hook=or_read(s,0x32ec0,0x508730,8);
    or_write(s,0x32ec4,object+0x20,8,0);or_write(s,0x32ec4,object+0x28,8,0);
    or_write(s,0x32ec8,object+0x18,8,receiver);
    if(hook){U argument=or_read(s,0x32ed0,0x508740,8),unlock=or_read(s,0x32ed4,0x508738,8);
        or_hook(s,0x32ed8,unlock,argument,0x32edc);}
    return object;
}
static U or_named_base(ObjectRegistry*s,U object,U name,U parent_object)
{
    or_write(s,0x323dc,object+8,4,0);or_write(s,0x323e4,object,8,0xd4e80);
    if(!name)or_stop(s,4,0x32688,0x291a4,0);
    U registry=or_malloc(s,0x940b4,0x30),parent=parent_object?or_read(s,0x32404,parent_object+0x10,8):0;
    s->out->registry=registry;or_registry(s,registry,object,parent);
    or_write(s,parent_object?0x32410:0x3259c,object+0x10,8,registry);
    unsigned length;
    for(length=0;length<31;length++){
        U pc=0x32414+(U)length*12;
        U byte=or_read(s,!parent_object&&!length?0x325a0:pc,name+length,1);
        if(!byte)break;
        or_write(s,pc+8,object+0x18+length,1,byte);
    }
    s->out->name_length=length;
    U vptr=or_read(s,0x326e0,object,8);or_write(s,0x326ec,object+0x18+length,1,0);
    U callback=or_read(s,0x326f8,0x508720,8);if(!callback)callback=0x32734;
    or_write(s,0x32704,object+0xc,4,0x08042006);or_write(s,0x32710,object+0x38,8,callback);
    U setter=or_read(s,0x32714,vptr+0x10,8);
    if(setter!=0x2cf5c)or_stop(s,4,0x32718,setter,0);
    (void)or_read(s,0x2cf60,object+8,4);or_write(s,0x2cf64,object+8,4,0x14);
    return object;
}
static int or_run(const mapper_bus*bus,U entry,const U args[4],U ret,U daif,unsigned profile,
    service_table_invoke_fn invoke,void*opaque,object_registry_result*out,unsigned allocation)
{
    if(!out)return 4;
    memset(out,0,sizeof(*out));out->daif=daif;
    ObjectRegistry state={.bus=bus,.out=out,.invoke=invoke,.opaque=opaque},*s=&state;
    s->heap=(Heap){.read=or_heap_read,.write=or_heap_write,.backed=or_backed,.out=&out->heap};
    ObjectRegistry*previous=object_registry_active;object_registry_active=s;
    if(!setjmp(s->escape)){
        int heap_error=setjmp(s->heap.escape);
        if(heap_error)or_stop(s,heap_error==100?1:4,out->heap.stop,out->heap.missing,out->heap.missing_size);
        if(!bus||!args||profile!=OBJECT_REGISTRY_SERIALIZED_SINGLE_PE)or_stop(s,4,entry,profile,0);
        U value;
        if(allocation)value=or_malloc(s,entry,args[0]);
        else if(entry==0x93ca8)value=or_aligned(s,args[0],args[1]);
        else if(entry==0x32e04){out->registry=args[0];value=or_registry(s,args[0],args[1],args[2]);}
        else if(entry==0x323c4)value=or_named_base(s,args[0],args[1],args[2]);
        else if(entry==0x2205c){
            value=or_named_base(s,args[0],args[1],args[2]);or_write(s,0x2207c,value,8,0xd4850);
            if(!args[3])or_stop(s,4,0x220a8,0x291a4,0);
            U existing=or_read(s,0x22088,0x5085d0,8);
            if(existing)or_stop(s,4,0x220d0,0x291a4,0);
            or_write(s,0x22094,value+0x40,8,args[3]);or_write(s,0x220a0,0x5085d0,8,value);
        }else{or_stop(s,4,entry,entry,0);value=0;}
        out->value=value;out->stop=ret;out->returned=1;
    }
    object_registry_active=previous;return(int)out->status;
}
int runtime_object_registry_allocate(const mapper_bus*bus,U entry,U request,U ret,U daif,unsigned profile,object_registry_result*out)
{U args[4]={request};return or_run(bus,entry,args,ret,daif,profile,NULL,NULL,out,1);}
int runtime_object_registry_reference(const mapper_bus*bus,U entry,const U args[4],U ret,U daif,unsigned profile,
    service_table_invoke_fn invoke,void*opaque,object_registry_result*out)
{return or_run(bus,entry,args,ret,daif,profile,invoke,opaque,out,0);}
