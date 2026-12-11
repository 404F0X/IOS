#include "mmu_runtime_callbacks_heap.h"
/* Reuse allocate/take_lock/drop_lock without changing the common heap file.
 * Build this translation unit instead of separately linking runtime_heap.c. */
#include "mmu_runtime_heap.c"

typedef struct {
    const ane_callback_bus *memory;
    ane_callbacks_heap_result *out;
    Heap heap;
} CallbackHeap;
static _Thread_local CallbackHeap *active;

static int heap_backing(U address,unsigned width)
{
    unsigned char bytes[16];
    if(width>sizeof(bytes) || !active->memory->read)return 0;
    return active->memory->read(active->memory->context,0,address,width,bytes);
}
static U heap_read(U address,unsigned width)
{
    unsigned char bytes[8];U value=0;
    if(width>sizeof(bytes) || !active->memory->read ||
       !active->memory->read(active->memory->context,0,address,width,bytes)){
        active->out->heap.missing=address;
        active->out->heap.missing_size=width;
        stop(&active->heap,0,100);
    }
    for(unsigned i=0;i<width;++i)value|=(U)bytes[i]<<(8*i);
    return value;
}
static void heap_write(U address,U low,U high,unsigned width)
{
    unsigned char bytes[16];
    for(unsigned i=0;i<8;++i){
        bytes[i]=(unsigned char)(low>>(8*i));
        bytes[i+8]=(unsigned char)(high>>(8*i));
    }
    if(width>sizeof(bytes) || !active->memory->write ||
       !active->memory->write(active->memory->context,0,address,width,bytes)){
        active->out->heap.missing=address;
        active->out->heap.missing_size=width;
        stop(&active->heap,0,100);
    }
}
static int direct_read(void *opaque,U pc,U address,size_t width,unsigned char *bytes)
{
    CallbackHeap *b=opaque;
    return b->memory->read && b->memory->read(b->memory->context,pc,address,width,bytes);
}
static int direct_write(void *opaque,U pc,U address,size_t width,const unsigned char *bytes)
{
    CallbackHeap *b=opaque;
    return b->memory->write && b->memory->write(b->memory->context,pc,address,width,bytes);
}
static U lock(CallbackHeap *b,U address)
{ ++b->out->lock_calls;return take_lock(&b->heap,address); }
static void unlock(CallbackHeap *b,U address,U status)
{ ++b->out->unlock_calls;drop_lock(&b->heap,address,status); }

static int native_invoke(void *opaque,U pc,U target,U x0,U *returned)
{
    CallbackHeap *b=opaque;Heap *h=&b->heap;
    ++b->out->service_calls;
    int error=setjmp(h->escape);
    if(error){b->out->heap_error=error;return 0;}
    if(pc==0x955fc && target==0xa575c){
        /* A575C sets W0=16, then 9F4A0 ->9F300 mutex/guard/heap lookup,
         * 9A3C4 allocation, 9F42C/A5354 status-dependent unlock. */
        (void)x0;
        if(!returned){b->out->unsupported_target=target;return 0;}
        ++b->out->allocation_calls;
        U guard=get(h,0xd9cb0,8,0x9f328);
        U status=lock(b,0x50ac70);
        U heap=get(h,0x50ae20,8,0x9f33c);
        if(!heap)stop(h,0x9f388,1); /* cold first-use initialization not this input */
        if(get(h,0xd9cb0,8,0x9f360)!=guard)stop(h,0x9f428,2);
        heap=get(h,0x50ae20,8,0x9f4bc);
        b->out->heap.heap=heap;b->out->heap.allocation_size=16;
        U result=allocate(h,heap,16);
        b->out->heap.allocation=result;
        unlock(b,0x50ac70,status);
        *returned=result;return 1;
    }
    if(pc==0x95614 && target==0x9baa8 && x0==0x50a540){
        /* Wrapper A56F8 only tests status against 80000006; no RAM write.
         * take_lock already stops before the unsupported contention path. */
        U status=lock(b,x0);if(returned)*returned=status;return 1;
    }
    if(pc==0x95638 && target==0x9b964 && x0==0x50a540){
        unlock(b,x0,0);if(returned)*returned=0;return 1;
    }
    b->out->unsupported_target=target;return 0;
}

static int run(const ane_callback_bus *memory,U callback,U table,uint32_t kind,
               ane_callbacks_heap_result *out,int resume)
{
    memset(out,0,sizeof(*out));
    CallbackHeap bridge={.memory=memory,.out=out};
    bridge.heap.read=heap_read;bridge.heap.write=heap_write;
    bridge.heap.backed=heap_backing;bridge.heap.out=&out->heap;
    ane_callback_bus bus={&bridge,direct_read,direct_write,native_invoke};
    CallbackHeap *previous=active;active=&bridge;
    int status=resume ? ane_callback_register_resume955f4(&bus,callback,table,kind,&out->registration)
                      : ane_callback_register(&bus,callback,kind,&out->registration);
    active=previous;return status;
}
int ane_callback_register_heap(const ane_callback_bus *memory,U callback,
                              uint32_t event_class,ane_callbacks_heap_result *out)
{ return run(memory,callback,0,event_class,out,0); }
int ane_callback_register_heap_resume955f4(const ane_callback_bus *memory,U callback,
                                         U table,uint32_t index,ane_callbacks_heap_result *out)
{ return run(memory,callback,table,index,out,1); }
