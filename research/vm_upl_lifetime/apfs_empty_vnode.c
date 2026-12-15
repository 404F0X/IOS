/* 21G93 vnode_create_empty; nearby XNU vfs_subr.c vnode_create_internal.
 * The empty-pool/under-capacity branch uses the existing context and
 * zalloc implementations on the caller's own Bus. */
#include "apfs_empty_vnode.h"
#include "vnode_reference.h"
#include "../typed_heap/iomalloc_allocator.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {
    const mapper_bus *bus;
    apfs_release_result *out;
    jmp_buf escape;
} Host;

static _Noreturn void stop(Host *h,unsigned status,U pc,U address,U width) {
    h->out->status=status;
    h->out->stop=pc;
    h->out->missing=address;
    h->out->width=width;
    longjmp(h->escape,1);
}
static _Noreturn void boundary(Host *h,U pc) {stop(h,4,pc,pc,0);}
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
static U thread(Host *h,U pc,U word) {
    U value=0;
    if(!h->bus || !h->bus->action ||
       !h->bus->action(h->bus->opaque,8,pc,word,&value))
        stop(h,3,pc,word,0);
    h->out->actions++;
    return value;
}
static void pending(Host *h,U pc,U target,U ret,U mask,const U args[8]) {
    service_table_call *call=&h->out->pending;
    *call=(service_table_call){.pc=pc,.target=target,.return_pc=ret,
                              .defined_argument_mask=mask};
    memcpy(call->arguments,args,sizeof(call->arguments));
}
static U context(Host *h) {
    vfs_vnode_reference_result child;
    U args[8]={0};
    pending(h,K(81a3670),K(8090af4),K(81a3674),0,args);
    vfs_vnode_reference(h->bus,K(8090af4),0,K(81a3674),1,NULL,NULL,&child);
    h->out->reads+=child.reads;
    h->out->writes+=child.writes;
    h->out->actions+=child.actions;
    if(child.status || !child.returned) {
        if(child.pending.target)h->out->pending=child.pending;
        stop(h,child.status ? child.status : 4,child.stop,child.missing,child.width);
    }
    memset(&h->out->pending,0,sizeof(h->out->pending));
    return child.value;
}
static void list_lock(Host *h,U th) {
    U depth=read_word(h,K(81a36bc),th+0x1a8,4);
    write_word(h,K(81a36c4),th+0x1a8,4,(uint32_t)(depth+1));
    U lock=K(abec9f8);
    if(read_word(h,K(81a36c8),lock,8)) {
        /* WFE is the first unsupported architectural operation. */
        stop(h,3,K(81a39e8),UINT64_C(0xd503205f),0);
    }
    U owner=read_word(h,K(81a36d0),lock,8);
    write_word(h,K(81a36d0),lock,8,owner ? owner : th);
    if(owner) {
        U args[8]={lock,th,K(79d1d10)};
        pending(h,K(81a39fc),K(802f9cc),K(81a3a00),7,args);
        boundary(h,K(802f9cc));
    }
}
static void list_unlock(Host *h) {
    write_word(h,K(802fb90),K(abec9f8),8,0);
    U th=thread(h,K(802fb94),UINT64_C(0xd538d088));
    U depth=read_word(h,K(802fb98),th+0x1a8,4);
    if(!depth) {
        U args[8]={0};
        pending(h,K(802fbc0),K(8736d80),K(802fbc4),0,args);
        boundary(h,K(8736d80));
    }
    depth=(uint32_t)(depth-1);
    write_word(h,K(802fba4),th+0x1a8,4,depth);
    if(!depth) {
        U cpu=read_word(h,K(802fbac),th+0x1a0,8);
        if(read_word(h,K(802fbb0),cpu+0x44,1)&4) {
            U args[8]={0};
            pending(h,K(802fbcc),K(815e44c),K(81a3dc0),0,args);
            boundary(h,K(815e44c));
        }
    }
}
static void allocate(Host *h) {
    U handle=read_word(h,K(81a3dc4),K(7a67140),8);
    U zone=read_word(h,K(81a3dc8),handle,8);
    U stats=read_word(h,K(81a3dc8),handle+8,8);
    U args[8]={zone,stats,0x8004};
    pending(h,K(81a3dd0),K(8088eb0),K(81a3dd4),7,args);
    iomalloc_allocator_result child;
    iomalloc_allocator_reference(h->bus,K(8088eb0),args,K(81a3dd4),NULL,NULL,&child);
    h->out->reads+=child.reads;
    h->out->writes+=child.writes;
    h->out->actions+=child.actions;
    if(child.pending.target)h->out->pending=child.pending;
    if(child.status || !child.returned) {
        U missing=child.missing;
        if(child.status==4 && !missing && child.pending.target==child.stop)
            missing=child.stop;
        stop(h,child.status ? child.status : 4,child.stop,missing,child.width);
    }
    /* The existing allocator stops before consuming a cache element. */
    h->out->value=child.value;
    boundary(h,K(81a3dd4));
}
static void run(Host *h,U sp) {
    U slot=sp+0x38;
    write_word(h,K(81a9140),slot,8,0);
    U vnode=read_word(h,K(81a353c),slot,8);
    if(vnode)boundary(h,K(81a3544));
    U ctx=context(h);
    U process=read_word(h,K(81a3674),ctx+0x18,8);
    if(!process)(void)read_word(h,K(81a4a14),K(7ad6100),8);
    U disabled=read_word(h,K(81a3694),K(abed448),4);
    U th=thread(h,K(81a36a8),UINT64_C(0xd538d098));
    list_lock(h,th);
    U calls=read_word(h,K(81a36e0),K(ab86a28),8);
    write_word(h,K(81a36e8),K(ab86a28),8,calls+1);
    int32_t desired=(int32_t)read_word(h,K(81a3708),K(aba0e84),4);
    (void)read_word(h,K(81a3710),K(ab86a20),4);
    int32_t maximum=(int32_t)read_word(h,K(81a3750),K(ab86a24),4);
    if(maximum>desired) {
        U count=read_word(h,K(81a375c),K(ab9a3f0),8);
        int32_t threshold=(int32_t)((uint32_t)maximum-100u);
        if((int64_t)count>threshold) {
            write_word(h,K(81a3774),K(ab86af8),1,1);
            U args[8]={K(ab86a38),0,0};
            pending(h,K(81a3788),K(8047c54),K(81a378c),7,args);
            boundary(h,K(8047c54));
        }
    }
    U count=read_word(h,K(81a3794),K(ab9a3f0),8);
    U dead=read_word(h,K(81a379c),K(ab86b00),8);
    U reused=read_word(h,K(81a37a4),K(ab86aa8),8);
    if((int64_t)(count-dead+reused)>=desired)boundary(h,K(81a37c8));
    U free_head=read_word(h,K(81a3b64),K(ab86a58),8);
    if(free_head)boundary(h,K(81a3b6c));
    write_word(h,K(81a3d2c),K(ab9a3f0),8,count+1);
    /* W26 is zero on the initial pass and VC_OPTIONS is exactly 1. */
    if(disabled) {
        int64_t desired_target=(int32_t)read_word(h,K(81a3d78),K(ab86a20),4);
        if((int64_t)count>=desired_target)boundary(h,K(81a3d84));
    }
    list_unlock(h);
    allocate(h);
}
int apfs_empty_vnode_reference(const mapper_bus *bus,const U x[31],U sp,
                               unsigned profile,apfs_release_result *out) {
    if(!out)return 4;
    memset(out,0,sizeof(*out));
    Host h={.bus=bus,.out=out};
    if(setjmp(h.escape))return (int)out->status;
    if(!x)boundary(&h,K(a708df4));
    if(profile!=7)stop(&h,3,K(a708df4),profile,0);
    run(&h,sp);
    return (int)out->status;
}
