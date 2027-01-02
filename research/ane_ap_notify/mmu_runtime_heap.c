/* Independent boundary-tag allocator for the retained 936a8 Frame.
 * Implements source algorithms, not the target final image. The callbacks
 * expose initial RAM plus these ordered writes. Stack execution is external.
 */
#include "mmu_runtime_heap.h"
#include <setjmp.h>
#include <string.h>

typedef heap_word U;
typedef struct {
    heap_read_fn read; heap_write_fn write; heap_backed_fn backed;
    heap_result *out; jmp_buf escape;
} Heap;

static void stop(Heap *h,U pc,int error)
{ h->out->stop=pc; longjmp(h->escape,error); }
static void require(Heap *h,U address,unsigned width,U pc)
{
    if(!h->backed(address,width)){
        h->out->missing=address;h->out->missing_size=width;stop(h,pc,100);
    }
}
static U get(Heap *h,U address,unsigned width,U pc)
{ require(h,address,width,pc);return h->read(address,width); }
static void put(Heap *h,U address,U low,U high,unsigned width,U pc)
{ require(h,address,width,pc);h->write(address,low,high,width); }
static U size_of(Heap *h,U address,U pc)
{return get(h,address,8,pc)&~UINT64_C(3);}

/* 9a210: free bit, next's previous-free bit and boundary-tag footer. */
static void mark_free(Heap *h,U block,U size)
{
    U previous=get(h,block,8,0x9a210)&2;
    put(h,block+8,0,0,16,0x9a214);
    put(h,block,size|previous|1,0,8,0x9a224);
    U next=block+(size&~UINT64_C(3));
    put(h,next,get(h,next,8,0x9a22c)|2,0,8,0x9a234);
    put(h,block+size_of(h,block,0x9a238)-8,size,0,8,0x9a244);
}

/* 9a24c: verify each neighbor before unlinking, including footer integrity. */
static void remove_free(Heap *h,U heap,U block)
{
    U size=size_of(h,block,0x9a258);
    if(get(h,block+size-8,8,0x9a264)!=size)stop(h,0x9a2ec,2);
    U previous=get(h,block+8,8,0x9a270),next;
    if(previous){
        if(get(h,previous+16,8,0x9a278)!=block)stop(h,0x9a2ec,2);
        U n=size_of(h,previous,0xa563c);
        if(get(h,previous+n-8,8,0xa5648)!=n)stop(h,0x9a2fc,2);
        next=get(h,block+16,8,0x9a28c);
        put(h,previous+16,next,0,8,0x9a290);
        next=get(h,block+16,8,0x9a294);
    }else{
        if(get(h,heap+0x90,8,0x9a2a0)!=block)stop(h,0x9a2ec,2);
        next=get(h,block+16,8,0x9a2ac);
        put(h,heap+0x90,next,0,8,0x9a2b0);
    }
    if(next){
        if(get(h,next+8,8,0x9a2b8)!=block)stop(h,0x9a2ec,2);
        U n=size_of(h,next,0x9a2c4);
        if(get(h,next+n-8,8,0x9a2d0)!=n)stop(h,0x9a308,2);
        put(h,next+8,previous,0,8,0x9a2dc);
    }
    put(h,block+8,0,0,16,0x9a2e4);
}

/* 9a32c: ascending size list; equal-sized blocks are inserted before peers. */
static void insert_free(Heap *h,U heap,U block)
{
    U size=size_of(h,block,0x9a338),previous=0,link=heap+0x90;
    U next=get(h,link,8,0x9a34c);
    while(next){
        U n=size_of(h,next,0x9a354);
        if(n>=size){
            if(get(h,next+n-8,8,0x9a374)!=n)stop(h,0x9a3b4,2);
            put(h,block+16,next,0,8,0x9a380);
            put(h,next+8,block,0,8,0x9a384);break;
        }
        previous=next;link=next+16;next=get(h,link,8,0x9a34c);
    }
    if(previous){
        U n=size_of(h,previous,0xa563c);
        if(get(h,previous+n-8,8,0xa5648)!=n)stop(h,0x9a3a8,2);
        put(h,block+8,previous,0,8,0x9a398);
    }
    put(h,link,block,0,8,0x9a3a0);
}

/* 9a17c: free and coalesce both neighbors before re-inserting. */
static void release_block(Heap *h,U heap,U user)
{
    U block=user-8;mark_free(h,block,size_of(h,block,0x9a194));
    U header=get(h,block,8,0x9a1a8),next=block+(header&~UINT64_C(3));
    if(get(h,next,1,0x9a1b4)&1){
        remove_free(h,heap,next);
        /*9A1C8 loads X1 before9A318 reads this block; callback reads
         * must not depend on the compiler's operand evaluation order. */
        U neighbor_size=size_of(h,next,0x9a1c8);
        U block_size=size_of(h,block,0x9a318);
        mark_free(h,block,neighbor_size+block_size);
        header=get(h,block,8,0x9a1d4);
    }
    if(header&2){
        U previous=block-get(h,user-16,8,0x9a1dc);
        remove_free(h,heap,previous);
        U block_size=size_of(h,user-8,0x9a1f0);
        U previous_size=size_of(h,previous,0x9a318);
        mark_free(h,previous,block_size+previous_size);
        block=previous;
    }
    insert_free(h,heap,block);
}

/* 9a3c4: first adequate sorted node; allocations split from its high end. */
static U allocate(Heap *h,U heap,U request)
{
    if(request>UINT64_MAX-16)return 0;
    U need=(request+15)&~UINT64_C(7);if(need<32)need=32;
    U block=get(h,heap+0x90,8,0x9a404),total;
    for(;;){
        if(!block)return 0;
        total=size_of(h,block,0x9a40c);
        if(total>=need)break;
        block=get(h,block+16,8,0x9a404);
    }
    U remaining=total-need;remove_free(h,heap,block);
    if(total<need+32){
        put(h,block,(get(h,block,8,0x9a438)&2)|total,0,8,0x9a444);
        put(h,block+total,get(h,block+total,8,0x9a448)&~UINT64_C(2),0,8,0x9a450);
    }else{
        U allocated=block+remaining;
        U header=get(h,block,8,0x9a458),allocated_header=get(h,allocated,8,0x9a464);
        U allocated_size=(header&~UINT64_C(3))-remaining;
        put(h,allocated,(allocated_header&2)|(allocated_size&~UINT64_C(1)),0,8,0x9a480);
        U following=allocated+(allocated_size&~UINT64_C(3));
        put(h,following,get(h,following,8,0x9a484)&~UINT64_C(2),0,8,0x9a490);
        mark_free(h,block,remaining);insert_free(h,heap,block);block=allocated;
    }
    return block+8;
}

/* Actual serialized mutex path. A competing owner remains a strict boundary. */
static U take_lock(Heap *h,U lock)
{
    U owner=get(h,0xd9e28,8,0x9bae4),old=get(h,lock,8,0x9bae8),expected=old&3;
    if(old==expected){put(h,lock,owner|expected,0,8,0x9baf8);return 0;}
    if((get(h,lock,8,0x9bb08)&~UINT64_C(3))==owner)return 0x20002;
    stop(h,0xa5ae0,3);return 0;
}
static void drop_lock(Heap *h,U lock,U status)
{
    if((uint32_t)status)return;
    U old=get(h,lock,8,0x9b964),owner=get(h,0xd9e28,8,0x9b96c),next=old&2;
    if(old!=(owner|next))stop(h,0xa5954,3);
    put(h,lock,next,0,8,0x9b97c);
}

int runtime_heap_reference(const U r[31],U sp,heap_read_fn read,
    heap_write_fn write,heap_backed_fn backed,heap_result *out)
{
    memset(out,0,sizeof(*out));
    Heap state={.read=read,.write=write,.backed=backed,.out=out},*h=&state;
    int error=setjmp(h->escape);if(error)return error;
    /* Saved 935b4 small zero loop: X2 is the count BEFORE its next SUBS. */
    if(r[30]!=0x9a0e8||r[1]!=0||r[2]%8)stop(h,0x936a8,1);
    U p=r[3],remaining=r[2];
    for(;;){put(h,p,r[1],0,8,0x936a8);p+=8;if(remaining<8)break;remaining-=8;}

    U heap=r[20],start=r[21],size=r[22],end=start+(size&~UINT64_C(3));
    out->heap=heap;out->extent_base=get(h,heap,8,0x99ff0);
    out->extent_size=r[19];out->sentinel=end;
    U flags=get(h,start,8,0x9a0e8)&2;
    put(h,start,flags|(size&~UINT64_C(1)),0,8,0x9a0f8);
    put(h,end,get(h,end,8,0x9a100)&~UINT64_C(2),0,8,0x9a108);
    if((uint32_t)r[23]==UINT32_MAX)
        put(h,start,get(h,start,8,0x9a114)&~UINT64_C(2),0,8,0x9a11c);
    release_block(h,heap,start+8);
    put(h,heap+0x88,get(h,heap+0x88,8,0x9a12c)+r[19],0,8,0x9a138);

    /* Unwind the retained registration/wrapper/first-use frames. These read
     * initial stack words, never a newly manufactured ancestor's RAM. */
    U registration_sp=sp+0x10,wrapper_sp=registration_sp+0x40;
    U outer_sp=wrapper_sp+0x30;
    U inner_status=get(h,registration_sp+0x18,8,0x9a140);
    drop_lock(h,0x50ac70,inner_status);
    U index=get(h,wrapper_sp,8,0x9f2fc)+8;
    while(index!=16){
        if(index>16)stop(h,0x9f40c,1);
        U base=get(h,outer_sp+0x18+index,8,0x9f414);
        U length=get(h,outer_sp+8+index,8,0x9f418);
        U nested=take_lock(h,0x50ac70);
        if(get(h,0x50ae20,8,0x9f33c)!=heap)stop(h,0x9f388,1);
        /* The actual second compiled initializer pair is the null terminator.
         * Further non-null region registration needs a distinct input path. */
        if(base&&length>=1024)stop(h,0x99f98,1);
        drop_lock(h,0x50ac70,nested);index+=8;
    }
    U guard=get(h,outer_sp+0x28,8,0x9f358);
    if(get(h,0xd9cb0,8,0x9f360)!=guard)stop(h,0x9f428,2);
    U lock_status=get(h,wrapper_sp+0x10,8,0x9f2fc);
    U request=get(h,outer_sp+0x58,8,0x9f374);
    out->allocation_size=request;
    if(get(h,0x50ae20,8,0x9f4bc)!=heap)stop(h,0x9f4c8,1);
    out->allocation=allocate(h,heap,request);
    drop_lock(h,0x50ac70,lock_status);
    out->stop=0x7b84;return 0;
}
