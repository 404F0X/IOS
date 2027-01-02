/* Real A3BCC/A3C68 state algorithm with real9F4E8 realloc and heap/mutex. */
#include "mmu_runtime_callback_vector.h"
#include <stdlib.h>
#define runtime_heap_reference callback_vector_heap_reference_internal
#include "mmu_runtime_heap.c"
#undef runtime_heap_reference

typedef struct {
    const mapper_bus *bus;callback_vector_result *out;Heap heap;jmp_buf escape;
} CallbackVector;
static _Thread_local CallbackVector *cv_active;

static void cv_stop(CallbackVector*c,unsigned status,U pc,U missing,U width)
{
    c->out->status=status;c->out->stop=pc;c->out->missing=missing;
    c->out->width=width;longjmp(c->escape,1);
}
static U cv_read(CallbackVector*c,U pc,U address,unsigned width)
{
    U value;
    if(!c->bus->read||!c->bus->read(c->bus->opaque,pc,address,width,&value))cv_stop(c,1,pc,address,width);
    c->out->reads++;return value;
}
static void cv_write(CallbackVector*c,U pc,U address,unsigned width,U value)
{
    if(width<8)value&=(UINT64_C(1)<<(8*width))-1;
    if(!c->bus->write||!c->bus->write(c->bus->opaque,pc,address,width,value))cv_stop(c,2,pc,address,width);
    c->out->writes++;
}
static int cv_backed(U address,unsigned width)
{
    U value;CallbackVector*c=cv_active;
    for(unsigned i=0;i<width;i+=8){unsigned n=width-i;if(n>8)n=8;
        if(!c->bus->read||!c->bus->read(c->bus->opaque,0,address+i,n,&value))return 0;
    }return 1;
}
static U cv_heap_read(U address,unsigned width)
{
    return cv_read(cv_active,0,address,width);
}
static void cv_heap_write(U address,U low,U high,unsigned width)
{
    for(unsigned i=0;i<width;i+=8){unsigned n=width-i;if(n>8)n=8;
        cv_write(cv_active,0,address+i,n,i?high:low);
    }
}
static void cv_pair(CallbackVector*c,U pc,U address,U a,U b)
{
    cv_write(c,pc,address,8,a);cv_write(c,pc,address+8,8,b);
}
static void cv_load32(CallbackVector*c,U pc,U source,U data[4])
{
    for(unsigned i=0;i<4;i++)data[i]=cv_read(c,pc+4*(i/2),source+8*i,8);
}
static void cv_store32(CallbackVector*c,U pc,U dest,const U data[4])
{
    cv_pair(c,pc,dest,data[0],data[1]);cv_pair(c,pc+4,dest+16,data[2],data[3]);
}
static void cv_copy(CallbackVector*c,U dest,U source,U size)
{
    if(dest-source<size)cv_stop(c,4,0x93828,source,size);
    if(size<64){
        while(size>=8){U v=cv_read(c,0x937f8,source,8);cv_write(c,0x937fc,dest,8,v);source+=8;dest+=8;size-=8;}
        while(size){U v=cv_read(c,0x93810,source++,1);cv_write(c,0x93814,dest++,1,v);size--;}
        return;
    }
    U delta=size<1024?0x80:0,first[4],pending[4],tail[4];
    U cursor=(dest+32)&~UINT64_C(31),offset=cursor-dest;
    cv_load32(c,0x93700+delta,source,first);source+=offset;
    cv_load32(c,0x93710+delta,source,pending);source+=32;size-=offset;
    cv_store32(c,0x93720+delta,dest,first);
    U old=size;size-=64;
    if(old>64)for(;;){
        cv_store32(c,0x93730+delta,cursor,pending);cursor+=32;
        cv_load32(c,0x9373c+delta,source,pending);source+=32;
        old=size;size-=32;if(old<=32)break;
    }
    source+=size;cv_load32(c,0x93754+delta,source,tail);
    cv_store32(c,0x9375c+delta,cursor,pending);cursor+=size;
    cv_store32(c,0x93768+delta,cursor+32,tail);
}
static void cv_zero64(CallbackVector*c,U pc,U address)
{
    for(unsigned i=0;i<4;i++)cv_pair(c,pc+4*i,address+16*i,0,0);
}
static void cv_zero(CallbackVector*c,U address,U size)
{
    if(size<64){
        while(size>=8){cv_write(c,0x936a8,address,8,0);address+=8;size-=8;}
        while(size){cv_write(c,0x936bc,address++,1,0);size--;}
        return;
    }
    U cursor=(address+64)&~UINT64_C(63),end=address+size,remaining=end-(cursor+64);
    if(size<1024){
        cv_zero64(c,0x93648,address);
        if(end>cursor+64)for(;;){
            cv_zero64(c,0x93670,cursor);cursor+=64;
            U old=remaining;remaining-=64;if(old<=64)break;
        }
        cursor+=remaining;cv_zero64(c,0x93690,cursor);
    }else{
        cv_zero64(c,0x93560,address);
        if(end>cursor+64)for(;;){
            U ignored;
            if(!c->bus->action||!c->bus->action(c->bus->opaque,CALLBACK_VECTOR_DC_ZVA,0x93588,cursor,&ignored))
                cv_stop(c,3,0x93588,cursor,0);
            cursor+=64;U old=remaining;remaining-=64;if(old<=64)break;
        }
        cursor+=remaining;cv_zero64(c,0x9359c,cursor);
    }
}
static U cv_realloc(CallbackVector*c,U original,U request)
{
    Heap*h=&c->heap;callback_vector_result*out=c->out;
    U guard=get(h,0xd9cb0,8,0x9f328),status=take_lock(h,0x50ac70);
    U heap=get(h,0x50ae20,8,0x9f33c);if(!heap)stop(h,0x9f388,1);
    if(get(h,0xd9cb0,8,0x9f360)!=guard)stop(h,0x9f428,2);
    heap=get(h,0x50ae20,8,0x9f50c);out->heap.heap=heap;
    U result=original,block=0,header=0,need=0,total=0;
    if(original&&request<=UINT64_MAX-16){
        block=original-8;need=(request+15)&~UINT64_C(7);if(need<32)need=32;
        header=get(h,block,8,0x9f528);total=header&~UINT64_C(3);
        if(need<=total)goto split;
        U next=block+total,following=get(h,next,8,0x9f54c);
        if((following&1)&&((following&~UINT64_C(3))+total)>=need){
            remove_free(h,heap,next);
            header=get(h,block,8,0x9f5dc);following=get(h,next,8,0x9f5e0);
            total=(header&~UINT64_C(3))+(following&~UINT64_C(3));
            put(h,block,total|(header&2),0,8,0x9f5f8);
            put(h,block+total,get(h,block+total,8,0x9f5fc)&~UINT64_C(2),0,8,0x9f604);
            header=get(h,block,8,0x9f608);total=header&~UINT64_C(3);goto split;
        }
    }
    out->heap.allocation_size=request;result=allocate(h,heap,request);out->heap.allocation=result;out->allocations++;
    if(original&&result){
        U length=(get(h,original-8,8,0x9f57c)&~UINT64_C(3))-8;
        if(length>request)length=request;
        cv_copy(c,result,original,length);heap=get(h,0x50ae20,8,0x9f59c);
        release_block(h,heap,original);out->frees++;
    }
    goto done;
split:
    if(total>=need+32){
        U tail=block+need;mark_free(h,tail,(header&~UINT64_C(3))-need);
        put(h,block,(get(h,block,8,0x9f630)&2)|need,0,8,0x9f63c);
        U tail_header=get(h,tail,8,0x9f640),tail_size=tail_header&~UINT64_C(3),next=tail+tail_size;
        put(h,tail,tail_header&~UINT64_C(2),0,8,0x9f650);
        if(get(h,next,1,0x9f654)&1){
            remove_free(h,heap,next);tail_size=size_of(h,tail,0x9f664);
            mark_free(h,tail,tail_size+(get(h,tail+tail_size,8,0x9f670)&~UINT64_C(3)));
        }
        insert_free(h,heap,tail);
    }
done:drop_lock(h,0x50ac70,status);return result;
}
static U cv_reserve(CallbackVector*c,U vector,U requested)
{
    U capacity=cv_read(c,0xa3c74,vector+0x18,8);c->out->old_capacity=capacity;
    if(capacity>requested){c->out->new_capacity=capacity;return vector;}
    U old=cv_read(c,0xa3c8c,vector,8),next=requested+10;
    cv_write(c,0xa3c98,vector+0x18,8,next);
    U resized=cv_realloc(c,old,next<<4);
    next=cv_read(c,0xa3ca0,vector+0x18,8);
    cv_write(c,0xa3cb4,vector,8,resized);
    c->out->old_buffer=old;c->out->new_buffer=resized;c->out->new_capacity=next;
    cv_zero(c,resized+(capacity<<4),(next-capacity)<<4);
    return resized+(capacity<<4);
}
static void cv_register(CallbackVector*c,U callback,U argument,U return_pc)
{
    if(!callback){c->out->value=UINT64_C(0x80000001);goto returned;}
    (void)take_lock(&c->heap,0xda1e0);
    U count=cv_read(c,0xa3bf8,0xda208,8),capacity=cv_read(c,0xa3bf8,0xda210,8);
    cv_reserve(c,0xda1f8,count+2);
    if(capacity){
        U next=cv_read(c,0xa3c0c,0xda210,8);
        if(capacity<next){
            U buffer=cv_read(c,0xa3c4c,0xda1f8,8),from=buffer+(capacity<<4)-16,to=buffer+(next<<4)-16;
            U a=cv_read(c,0xa3c58,from,8),b=cv_read(c,0xa3c58,from+8,8);
            cv_pair(c,0xa3c5c,to,a,b);cv_pair(c,0xa3c60,from,0,0);
        }
    }
    count=cv_read(c,0xa3c18,0xda208,8);
    U buffer=cv_read(c,0xa3c1c,0xda1f8,8);count++;
    cv_write(c,0xa3c2c,0xda208,8,count);cv_pair(c,0xa3c30,buffer+(count<<4),callback,argument);
    drop_lock(&c->heap,0xda1e0,0);c->out->count=count;c->out->value=0;
returned:c->out->returned=1;c->out->stop=return_pc;
}
static int cv_execute(const mapper_bus*bus,U a,U b,U return_pc,unsigned reserve,callback_vector_result*out)
{
    if(!out)return 4;
    memset(out,0,sizeof(*out));out->stop=reserve?0xa3c68:0xa3bcc;
    if(!bus||!bus->read||!bus->write){out->status=4;return 4;}
    CallbackVector*c=calloc(1,sizeof(*c));if(!c){out->status=4;return 4;}
    c->bus=bus;c->out=out;c->heap.read=cv_heap_read;c->heap.write=cv_heap_write;
    c->heap.backed=cv_backed;c->heap.out=&out->heap;
    CallbackVector*previous=cv_active;cv_active=c;
    if(!setjmp(c->escape)){
        int error=setjmp(c->heap.escape);
        if(error)cv_stop(c,error==100?1:error==101?2:4,out->heap.stop,out->heap.missing,out->heap.missing_size);
        if(reserve){out->value=cv_reserve(c,a,b);out->stop=return_pc;out->returned=1;}
        else cv_register(c,a,b,return_pc);
    }
    cv_active=previous;free(c);return out->status;
}
int runtime_callback_vector_register(const mapper_bus*b,U callback,U argument,U return_pc,callback_vector_result*out)
{
    return cv_execute(b,callback,argument,return_pc,0,out);
}
int runtime_callback_vector_reserve(const mapper_bus*b,U vector,U requested,U return_pc,callback_vector_result*out)
{
    return cv_execute(b,vector,requested,return_pc,1,out);
}
