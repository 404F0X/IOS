/* 21G93 thread_wakeup_prim(event, FALSE, THREAD_AWAKENED).
 * Serialized LSE ticket locks; only the ordinary global queue's empty path
 * is executed. A nonempty queue stops before examining a waiting thread. */
#include "vnode_wakeup.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct { const mapper_bus *bus; apfs_release_result *out; jmp_buf escape; } Host;

static _Noreturn void stop(Host *h,unsigned status,U pc,U address,U width) {
    h->out->status=status; h->out->stop=pc;
    h->out->missing=address; h->out->width=width;
    longjmp(h->escape,1);
}
static _Noreturn void boundary(Host *h,U pc) { stop(h,4,pc,pc,0); }
static U read_word(Host *h,U pc,U address,unsigned width) {
    U value=0;
    if(!h->bus || !h->bus->read ||
       !h->bus->read(h->bus->opaque,pc,address,width,&value))
        stop(h,1,pc,address,width);
    h->out->reads++;
    return width==8 ? value : value&((UINT64_C(1)<<(8*width))-1);
}
static void write_word(Host *h,U pc,U address,unsigned width,U value) {
    if(width<8)value&=(UINT64_C(1)<<(8*width))-1;
    if(!h->bus || !h->bus->write ||
       !h->bus->write(h->bus->opaque,pc,address,width,value))
        stop(h,2,pc,address,width);
    h->out->writes++;
}
static U action(Host *h,unsigned kind,U pc,U operand) {
    U value=0;
    if(!h->bus || !h->bus->action ||
       !h->bus->action(h->bus->opaque,kind,pc,operand,&value))
        stop(h,3,pc,operand,0);
    h->out->actions++;
    return value;
}
static _Noreturn void callee(Host *h,U pc,U target,U ret,U mask,U a0,U a1,U a2) {
    h->out->pending=(service_table_call){.pc=pc,.target=target,.return_pc=ret,
        .defined_argument_mask=mask,.arguments={a0,a1,a2}};
    boundary(h,target);
}
static uint32_t event_hash(U event) {
    uint32_t hash=0;
    for(unsigned i=0;i<8;i++) {
        hash+=(uint8_t)(event>>(i*8));
        hash+=hash<<10;
        hash^=hash>>6;
    }
    hash+=hash<<3; hash^=hash>>11; hash+=hash<<15;
    return hash;
}
static void unlock(Host *h,U queue) {
    U ticket=read_word(h,K(802f588),queue+6,1);
    write_word(h,K(802f590),queue+6,1,ticket+1);
    U thread=action(h,MAPPER_MRS,K(802f594),UINT64_C(0xd538d088));
    uint32_t depth=(uint32_t)read_word(h,K(802f598),thread+0x1a8,4);
    if(!depth)callee(h,K(802f5c0),K(8736d80),K(802f5c4),0,0,0,0);
    depth--;
    write_word(h,K(802f5a4),thread+0x1a8,4,depth);
    if(!depth) {
        U cpu=read_word(h,K(802f5ac),thread+0x1a0,8);
        if(read_word(h,K(802f5b0),cpu+0x44,1)&4)
            callee(h,K(802f5cc),K(815e44c),K(8080d38),0,0,0,0);
    }
}
static void interrupts(Host *h) {
    U daif=action(h,MAPPER_MRS,K(815ab40),UINT64_C(0xd53b4233));
    if(!(daif&0x80))return;
    U thread=action(h,MAPPER_MRS,K(815ab50),UINT64_C(0xd538d094));
    if(!read_word(h,K(815ab54),thread+0x1a8,4)) {
        U cpu=read_word(h,K(815ab64),thread+0x1a0,8);
        if(read_word(h,K(815ab68),cpu+0x44,1)&4)
            callee(h,K(815ab60),K(7ff5684),K(815ab64),0,0,0,0);
    }
    (void)action(h,MAPPER_DAIFCLR,K(815ab70),7);
}
static void run(Host *h,U event,U return_pc) {
    if(!event) {
        /* Assertion formatting uses private stack; panic itself is outside. */
        callee(h,K(8047d70),K(872d078),K(8047d74),1,K(704fbca),0,0);
    }
    U table=read_word(h,K(8047c74),K(79d3a60),8);
    uint32_t count=(uint32_t)read_word(h,K(8047d04),K(79d3a68),4);
    U queue=table+(U)(event_hash(event)&(count-1))*24;
    if(!queue)callee(h,K(8082d10),K(873166c),K(8082d14),1,queue,0,0);
    if(!(read_word(h,K(8082c24),queue+5,1)&1))
        callee(h,K(8082d18),K(873166c),K(8082d1c),1,queue,0,0);
    U flags=read_word(h,K(8082c38),queue,4);
    unsigned irq_queue=((uint32_t)((flags&7)-1)<2);
    U thread,daif=0;
    if(irq_queue) {
        thread=action(h,MAPPER_MRS,K(8082c4c),UINT64_C(0xd538d088));
        daif=action(h,MAPPER_MRS,K(8082c50),UINT64_C(0xd53b4237));
        if(!(daif&0x80))(void)action(h,MAPPER_DAIFSET,K(8082c58),7);
    }else{
        thread=action(h,MAPPER_MRS,K(8082c94),UINT64_C(0xd538d088));
    }
    U depth=read_word(h,irq_queue?K(8082c60):K(8082c98),thread+0x1a8,4);
    write_word(h,irq_queue?K(8082c68):K(8082ca0),thread+0x1a8,4,(uint32_t)(depth+1));
    U pc=irq_queue?K(8082c70):K(8082ca8);
    uint32_t lock=(uint32_t)read_word(h,pc,queue+4,4);
    write_word(h,pc,queue+4,4,lock+UINT32_C(0x01000000));
    if((lock>>24)!=((lock>>16)&255))
        callee(h,irq_queue?K(8082cf4):K(8082d08),K(802f0f0),
               irq_queue?K(8082cf8):K(8082d0c),7,queue+4,lock>>24,K(79d3a70));

    flags=read_word(h,K(8080da0),queue,4);
    if((flags&7)!=1)boundary(h,(flags&7)==2?K(8080e70):K(8080dc4));
    table=read_word(h,K(8080eac),K(79d3a60),8);
    count=(uint32_t)read_word(h,K(8080eb4),K(79d3a68),4);
    unsigned global=table<=queue && table+(U)count*24>queue;
    if(!global || !((uint32_t)event&((~(uint32_t)flags)>>5))) {
        U head=read_word(h,K(80815d0),queue+8,8);
        if(head)boundary(h,K(8081600));
        if(global) {
            flags=read_word(h,K(8080f38),queue,4);
            unsigned type=(unsigned)(flags&7);
            if(type>6 || !(UINT32_C(0x76)&(UINT32_C(1)<<type))) {
                if(type==3 && read_word(h,K(8081028),queue+8,8))
                    boundary(h,K(8080f60));
            }else if(read_word(h,K(8080f60),queue+8,8)) {
                boundary(h,K(8080f68));
            }
            write_word(h,K(8081034),queue,4,flags&0x1f);
        }
    }
    unlock(h,queue);
    if(irq_queue && !(daif&0x80))interrupts(h);
    h->out->value=0x30; /* KERN_NOT_WAITING */
    h->out->stop=return_pc; h->out->returned=1;
}
int vnode_wakeup_reference(const mapper_bus *bus,U event,U return_pc,apfs_release_result *out) {
    if(!out)return 4;
    memset(out,0,sizeof(*out));
    Host h={.bus=bus,.out=out};
    if(setjmp(h.escape))return (int)out->status;
    run(&h,event,return_pc);
    return (int)out->status;
}
