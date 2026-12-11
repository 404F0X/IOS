#include "mmu_runtime_irq_controller.h"
#include <stdlib.h>
/* Reuse the allocator and serialized mutex algorithms without editing them. */
#include "mmu_runtime_heap.c"
typedef struct {
    const mapper_bus *bus;irq_controller_result *out;Heap allocator;
    U ttbr,daif;jmp_buf escape;
} IRQController;
static _Thread_local IRQController *irq_active;
static void irq_halt(IRQController*c,unsigned status,U pc,U address,U width)
{c->out->status=status;c->out->stop=pc;c->out->missing=address;c->out->width=width;longjmp(c->escape,1);}
static U irq_read(IRQController*c,U pc,U address,unsigned width)
{U value=0;if(!c->bus->read||!c->bus->read(c->bus->opaque,pc,address,width,&value))irq_halt(c,1,pc,address,width);c->out->reads++;return value;}
static void irq_write(IRQController*c,U pc,U address,U value,unsigned width)
{if(!c->bus->write||!c->bus->write(c->bus->opaque,pc,address,width,value))irq_halt(c,2,pc,address,width);c->out->writes++;}
static int irq_heap_backed(U address,unsigned width)
{
    IRQController*c=irq_active;U value;
    if(!c->bus->read)return 0;
    for(unsigned j=0;j<width;j+=8){unsigned n=width-j;if(n>8)n=8;if(!c->bus->read(c->bus->opaque,0,address+j,n,&value))return 0;}
    return 1;
}
static U irq_heap_read(U address,unsigned width)
{
    IRQController*c=irq_active;U value=0;
    if(!c->bus->read||!c->bus->read(c->bus->opaque,0,address,width,&value)){
        c->out->heap.missing=address;c->out->heap.missing_size=width;stop(&c->allocator,0,100);
    }c->out->reads++;return value;
}
static void irq_heap_write(U address,U low,U high,unsigned width)
{
    IRQController*c=irq_active;
    for(unsigned j=0;j<width;j+=8){unsigned n=width-j;if(n>8)n=8;
        if(!c->bus->write||!c->bus->write(c->bus->opaque,0,address+j,n,j?high:low)){
            c->out->heap.missing=address+j;c->out->heap.missing_size=n;stop(&c->allocator,0,101);
        }c->out->writes++;
    }
}
static U irq_allocate(IRQController*c,U request)
{
    Heap*h=&c->allocator;irq_controller_result*out=c->out;
    if(out->allocation_count>=4)irq_halt(c,4,0x9f4a0,request,0);
    int error=setjmp(h->escape);
    if(error)irq_halt(c,error==100?1:error==101?2:4,out->heap.stop,out->heap.missing,out->heap.missing_size);
    U guard=get(h,0xd9cb0,8,0x9f328),status=take_lock(h,0x50ac70);
    U heap=get(h,0x50ae20,8,0x9f33c);if(!heap)stop(h,0x9f388,1);
    if(get(h,0xd9cb0,8,0x9f360)!=guard)stop(h,0x9f428,2);
    heap=get(h,0x50ae20,8,0x9f4bc);out->heap.heap=heap;out->heap.allocation_size=request;
    U allocated=allocate(h,heap,request);out->heap.allocation=allocated;
    drop_lock(h,0x50ac70,status);
    U i=out->allocation_count++;out->requests[i]=request;out->allocations[i]=allocated;return allocated;
}
static U irq_base(IRQController*c,U object)
{
    U flags=irq_read(c,0x96bb4,object+24,1);
    if(!(flags&1)){
        U base=irq_read(c,0x96bc0,object+8,8);
        if(base){
            U length=irq_read(c,0x96bc8,object+16,8);
            int status=runtime_device_map(c->bus,base,length?length:1,c->ttbr,c->daif,&c->out->mapper);
            c->daif=c->out->mapper.daif;
            if(status)irq_halt(c,status,c->out->mapper.stop,c->out->mapper.address,c->out->mapper.width);
            U mapped=c->out->mapper.value;if(!mapped)return 0x80000005;
            flags=irq_read(c,0x96bdc,object+24,1);irq_write(c,0x96be0,object+8,mapped,8);
        }
    }irq_write(c,0x96bec,object+24,flags|1,1);return 0;
}
static void irq_apply_tail(IRQController*c,U object,uint32_t mode)
{
    U base;
    U masks=irq_read(c,0x97b10,object+0x58,8);
    for(U offset=0;offset<64;offset+=4){
        base=irq_read(c,0x97b20,object+8,8);U mask=irq_read(c,0x97b24,masks+offset,4);
        irq_write(c,0x97b2c,base+offset+0xa00,mask,4);
        mask=irq_read(c,0x97b30,masks+offset,4);base=irq_read(c,0x97b34,object+8,8);
        irq_write(c,0x97b44,base+offset+0xa80,(uint32_t)~mask,4);
    }
    base=irq_read(c,0x97b4c,object+8,8);irq_write(c,0x97b54,base+0x1000,10,4);
    base=irq_read(c,0x97b58,object+8,8);irq_write(c,0x97b5c,base+0x1004,10,4);
    if(mode<=8){
        base=irq_read(c,0x97b6c,object+8,8);irq_write(c,0x97b74,base+0x1018,2,4);
        base=irq_read(c,0x97b78,object+8,8);irq_write(c,0x97b7c,base+0x1018,2,4);
    }
}
static void irq_apply(IRQController*c,U object,uint32_t mode)
{
    U base=irq_read(c,0x97b04,object+8,8);irq_write(c,0x97b0c,base+0xc88,1,4);
    irq_apply_tail(c,object,mode);
}
static void irq_fill64(IRQController*c,U address)
{
    /* Actual935B4(ff,40) ->93648 four STPs; length64 always repeats that
     * same four beats at93690 after its alignment/tail calculation. */
    for(unsigned pass=0;pass<2;pass++)for(unsigned j=0;j<4;j++){
        U pc=(pass?0x93690:0x93648)+4*j;
        irq_write(c,pc,address+16*j,UINT64_MAX,8);irq_write(c,pc,address+16*j+8,UINT64_MAX,8);
    }
}
static __attribute__((noinline)) void irq_initialize(IRQController*c,const U registers[31],unsigned cut)
{
    U object=registers[0];if((uint32_t)registers[1]!=1)irq_halt(c,4,0x973ac,registers[1],0);
    irq_write(c,0x973d4,object+0x50,0,4);
    U value=irq_base(c,object);if(value){c->out->value=value;goto returned;}
    c->out->value=0x80000005;
    irq_write(c,0x973f0,object+0x20,0,1);irq_write(c,0x973f4,object+0x28,0x13,4);irq_write(c,0x973f8,object+0x30,0,8);
    U descriptors=irq_allocate(c,0x130);irq_write(c,0x97404,object+0x38,descriptors,8);
    if(!descriptors)goto returned;
    for(U offset=0;offset<0x130;offset+=16){irq_write(c,0x97420,descriptors+offset,0,8);irq_write(c,0x97420,descriptors+offset+8,descriptors+offset,8);}
    irq_write(c,0x97530,object+0x24,0,4);
    U p4=irq_allocate(c,4);irq_write(c,0x97538,object+0x40,p4,8);
    U p1=irq_allocate(c,1);p4=irq_read(c,0x97544,object+0x40,8);irq_write(c,0x97548,object+0x48,p1,8);
    if(!p4||!p1)goto returned;
    irq_write(c,0x9755c,p4,UINT32_MAX,4);
    U masks=irq_allocate(c,0x40);irq_write(c,0x97564,object+0x58,masks,8);if(!masks)goto returned;
    irq_fill64(c,masks);
    if(cut)irq_halt(c,5,0x97b04,0,0);
    irq_apply(c,object,1);c->out->value=0;
returned:c->out->returned=1;c->out->stop=registers[30];
}
static IRQController *irq_begin(const mapper_bus*bus,irq_controller_result*out)
{
    memset(out,0,sizeof(*out));IRQController*c=calloc(1,sizeof(*c));
    if(!c){out->status=4;return NULL;}
    c->bus=bus;c->out=out;c->allocator.read=irq_heap_read;c->allocator.write=irq_heap_write;
    c->allocator.backed=irq_heap_backed;c->allocator.out=&out->heap;return c;
}
int runtime_irq_controller(const mapper_bus*bus,const U registers[31],U ttbr,U daif,unsigned cut,irq_controller_result*out)
{
    IRQController*c=irq_begin(bus,out);if(!c)return 4;
    c->ttbr=ttbr;c->daif=daif;IRQController*previous=irq_active;irq_active=c;
    if(!setjmp(c->escape))irq_initialize(c,registers,cut);
    out->daif=c->daif;irq_active=previous;free(c);return out->status;
}
int runtime_irq_controller_apply(const mapper_bus*bus,U receiver,uint32_t mode,irq_controller_result*out)
{
    IRQController*c=irq_begin(bus,out);if(!c)return 4;
    if(!setjmp(c->escape)){irq_apply(c,receiver,mode);out->value=receiver;out->returned=1;out->stop=0x974e0;}
    free(c);return out->status;
}
int runtime_irq_controller_resume97b0c(const mapper_bus*bus,const U registers[31],U sp,irq_controller_result*out)
{
    IRQController*c=irq_begin(bus,out);if(!c)return 4;
    if(!setjmp(c->escape)){
        irq_write(c,0x97b0c,registers[8]+0xc88,(uint32_t)registers[9],4);
        irq_apply_tail(c,registers[0],(uint32_t)registers[1]);
        out->value=0;out->returned=1;out->stop=irq_read(c,0x97500,sp+24,8);
    }
    free(c);return out->status;
}
