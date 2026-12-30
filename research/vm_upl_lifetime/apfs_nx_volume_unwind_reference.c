/* Readable 21G93 A781580 -> A72E110 -> A781AAC normal failed mount unwind.
 * The sole external result is a null IOMedia lookup. Registry construction
 * and diagnostic output are service boundaries; APFS decisions, borrowed
 * vnode/dev selection, mutexes, counts, clearing and magazine return are C.
 * Public XNU kalloc.c kfree_ext(), zalloc.c zfree_ext() supply the free shape.
 */
#include <stdint.h>
#include <stddef.h>
#include <string.h>

typedef int (*read_memory)(void *,uint64_t,void *,size_t);
typedef int (*write_memory)(void *,uint64_t,const void *,size_t);
typedef void (*phase_event)(void *,unsigned,const uint64_t *);
struct unwind_input {
    uint64_t volume,arguments,sp,thread,accounting,media_result;
    uint64_t metadata_pointer,zone_array,data_heap,magazine_capacity;
};
struct unwind_output {
    uint64_t nx,device_context,vnode,device,eligibility_errno;
    uint64_t flags_before,flags_after,mount_before,mount_after;
    uint64_t accounting_before,accounting_after,slot_bytes,zone,cache;
    uint64_t free_before,free_after,heap_freed_before,heap_freed_after;
    uint64_t cleanup_nx,cleanup_volume,cleanup_option;
};
struct model {
    const struct unwind_input *in; struct unwind_output *out;
    read_memory read;write_memory write;phase_event event;void *context;
};
static int get(struct model *m,uint64_t a,size_t n,uint64_t *v)
{
    unsigned char b[8];if(n>8||!m->read(m->context,a,b,n))return 14;
    *v=0;for(size_t j=0;j<n;++j)*v|=(uint64_t)b[j]<<(8*j);return 0;
}
static int put(struct model *m,uint64_t a,size_t n,uint64_t v)
{
    unsigned char b[8];for(size_t j=0;j<n;++j)b[j]=(unsigned char)(v>>(8*j));
    return m->write(m->context,a,b,n)?0:14;
}
#define GET(a,n,v) do{int e=get(m,(a),(n),&(v));if(e)return e;}while(0)
#define PUT(a,n,v) do{int e=put(m,(a),(n),(v));if(e)return e;}while(0)
#define REQUIRE(c) do{if(!(c))return 95;}while(0)
static void emit(struct model *m,unsigned phase,uint64_t sp,uint64_t a,
    uint64_t b,uint64_t c,uint64_t d)
{
    const uint64_t args[5]={sp,a,b,c,d};m->event(m->context,phase,args);
}
static int mutex(struct model *m,uint64_t a,int acquire)
{
    uint64_t tid,owner;GET(m->in->thread+0x4a0,4,tid);GET(a+8,8,owner);
    REQUIRE(tid&&owner==(acquire?0:tid));PUT(a+8,acquire?8:4,acquire?tid:0);return 0;
}
static int free_arguments(struct model *m)
{
    struct unwind_output *out=m->out;const struct unwind_input *in=m->in;
    uint64_t table,meta,index,offset,size,cpu,number,delta,stats,cache,slots,count,cap;
    GET(in->metadata_pointer,8,table);
    meta=table+((in->arguments>>14)&UINT32_MAX)*16;
    GET(meta,2,index);index&=0x3ff;out->zone=in->zone_array+index*192;
    GET(out->zone+0x34,2,size);GET(out->zone+0x36,2,offset);
    REQUIRE(size==384&&(in->arguments&0x3fff)>=offset);
    REQUIRE(((in->arguments&0x3fff)-offset)%size==0);
    GET(in->thread+0x1a0,8,cpu);GET(cpu,2,number);REQUIRE(number==0);
    delta=number<<14;
    /* The variable view's known 0x6c flags select the existing data heap;
     * its per-view stats pointer is null. No target-result pointer is used. */
    GET(in->data_heap,8,stats);REQUIRE(stats);
    GET(stats+delta+8,8,out->heap_freed_before);
    GET(out->zone+0x40,8,cache);REQUIRE(cache);cache+=delta;
    GET(cache+6,2,count);GET(in->magazine_capacity,2,cap);REQUIRE(count<cap);
    GET(cache+16,8,slots);GET(slots+count*8,8,offset);REQUIRE(!offset);
    out->cache=cache;out->slot_bytes=size;out->free_before=count;
    /* kfree_ext clears the whole 384-byte element, including size-class tail. */
    {unsigned char zero[384]={0};
        if(!m->write(m->context,in->arguments,zero,sizeof zero))return 14;}
    out->heap_freed_after=out->heap_freed_before+size;
    PUT(stats+delta+8,8,out->heap_freed_after);
    PUT(cache+6,2,count+1);PUT(slots+count*8,8,in->arguments);
    out->free_after=count+1;return 0;
}
static int execute(struct model *m)
{
    const struct unwind_input *in=m->in;struct unwind_output *out=m->out;
    uint64_t v,selected,device_context,spec,count;
    REQUIRE(in->media_result==0&&in->sp>=0x20);
    GET(in->arguments+8,2,v);REQUIRE(v==2);
    GET(in->volume+0xd0,8,out->nx);
    GET(in->volume+0x120,8,out->flags_before);REQUIRE(out->flags_before==0x20);
    GET(in->sp+0xc8,8,v);REQUIRE(v==in->volume);
    GET(in->sp+0xd0,8,v);REQUIRE(v==out->nx);
    GET(in->sp+0x60,8,v);REQUIRE(!v); /* no earlier temporary heap buffer */
    GET(in->sp+0x68,4,v);REQUIRE(v); /* acquired mount-count path */
    GET(in->sp+0x50,8,out->cleanup_option);REQUIRE(!out->cleanup_option);
    GET(out->nx+0x24c,4,out->mount_before);REQUIRE(out->mount_before==1);
    GET(out->nx+0x13c,1,v);REQUIRE(!v); /* no count-zero wakeup */
    GET(in->accounting,8,out->accounting_before);REQUIRE(out->accounting_before>=0x144);
    emit(m,1,in->sp,in->volume,0,0,0); /* A72E110 */
    GET(in->volume+0x2170,8,v);REQUIRE(!v);
    GET(out->nx+0x240,8,v);REQUIRE(!v);
    GET(in->volume+0x380,8,selected);
    if(!selected)selected=out->nx+0xc8;
    GET(selected,8,device_context);GET(device_context,8,out->vnode);
    out->device_context=device_context;
    GET(out->vnode+0x78,8,spec);GET(spec+0x18,4,out->device);
    /* vnode_specrdev borrows the already referenced vnode; no new vnode ref. */
    emit(m,2,in->sp-0x20,out->device,0,0,0); /* A71D880 */
    emit(m,3,in->sp-0x20,in->media_result,0,0,0); /* A72E210 */
    out->eligibility_errno=1; /* null result -> EPERM, A72E218 */
    emit(m,4,in->sp,out->eligibility_errno,0,0,0); /* A7815A0 */
    emit(m,5,in->sp,0,0,0,0); /* diagnostics complete, A781A58 */
    {int e=mutex(m,in->volume+0x1f58,1);if(e)return e;}
    out->flags_after=(out->flags_before&~UINT64_C(0x20))|0x800;
    PUT(in->volume+0x120,8,out->flags_after);
    {int e=mutex(m,in->volume+0x1f58,0);if(e)return e;}
    emit(m,6,in->sp,out->nx,0,0,0); /* A7754B0 */
    {int e=mutex(m,out->nx+0x1c8,1);if(e)return e;}
    GET(out->nx+0x24c,4,count);REQUIRE(count);out->mount_after=count-1;
    PUT(out->nx+0x24c,4,out->mount_after);
    {int e=mutex(m,out->nx+0x1c8,0);if(e)return e;}
    emit(m,7,in->sp,out->nx+0x1c8,0,0,0); /* A781A90 */
    out->accounting_after=out->accounting_before-0x144;
    PUT(in->accounting,8,out->accounting_after);
    {int e=free_arguments(m);if(e)return e;}
    emit(m,8,in->sp,out->zone,out->cache,in->arguments,out->slot_bytes); /* A781AAC */
    out->cleanup_nx=out->nx;out->cleanup_volume=in->volume;
    emit(m,9,in->sp,out->cleanup_nx,out->cleanup_volume,out->cleanup_option,0);
    return 0; /* next call is A77989C; the VFS mount has not returned */
}
int apfs_nx_volume_unwind_reference(const struct unwind_input *in,
    read_memory read,write_memory write,phase_event event,void *context,
    struct unwind_output *out)
{
    if(!in||!read||!write||!event||!out)return 22;
    memset(out,0,sizeof(*out));struct model m={in,out,read,write,event,context};return execute(&m);
}
