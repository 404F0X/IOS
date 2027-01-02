/* New same-Bus second-extent registration tail, no caller malloc/unlock.
 * Reuse boundary-tag/coalescing/list algorithms, never their saved inventory.
 */
#include "mmu_runtime_extent.h"
#define runtime_heap_reference extent_unused_retained_heap_prefix
#include "mmu_runtime_heap.c"
#undef runtime_heap_reference

int runtime_extent_reference(const U r[31],U sp,heap_read_fn read,
    heap_write_fn write,heap_backed_fn backed,extent_result *out)
{
    (void)sp;memset(out,0,sizeof(*out));
    heap_result scratch={0};
    Heap state={.read=read,.write=write,.backed=backed,.out=&scratch},*h=&state;
    int error=setjmp(h->escape);
    if(error){out->stop=scratch.stop;out->missing=scratch.missing;
        out->missing_size=scratch.missing_size;return error;}
    if(r[30]!=0x9a0e8||r[1]!=0||r[2]%8)stop(h,0x936a8,1);

    /* The pending small memset starts with STR, before the next SUBS X2,8.
     * Thus the normal X2=0x18 Frame performs four, not three, 8-byte stores. */
    U p=r[3],remaining=r[2];
    for(;;){put(h,p,r[1],0,8,0x936a8);p+=8;if(remaining<8)break;remaining-=8;}

    U heap=r[20],start=r[21],size=r[22],end=start+(size&~UINT64_C(3));
    out->heap=heap;out->length=r[19];out->sentinel=end;
    /* The earlier target stores have already added the region declaration.
     * Find that actual record; the first entry is the older static extent. */
    U count=get(h,heap+0x80,8,0x99fe0);
    if(count>8)stop(h,0x9a15c,1);
    for(U i=0;i<count;i++){
        U base=get(h,heap+i*16,8,0x9a00c),length=get(h,heap+i*16+8,8,0x9a00c);
        U aligned=((base+15)&~UINT64_C(7))-8;
        if(aligned==start&&length==r[19]){out->base=base;break;}
    }
    if(!out->base)stop(h,0x9a0e8,1);

    U flags=get(h,start,8,0x9a0e8)&2;
    put(h,start,flags|(size&~UINT64_C(1)),0,8,0x9a0f8);
    put(h,end,get(h,end,8,0x9a100)&~UINT64_C(2),0,8,0x9a108);
    if((uint32_t)r[23]==UINT32_MAX)
        put(h,start,get(h,start,8,0x9a114)&~UINT64_C(2),0,8,0x9a11c);

    release_block(h,heap,start+8);
    put(h,heap+0x88,get(h,heap+0x88,8,0x9a12c)+r[19],0,8,0x9a138);
    out->free_head=get(h,heap+0x90,8,0x9a13c);
    out->stop=0x9f2e8;return 0;
}
