/* 21G93 vnode_getwithvid@81A6320, ordinary uncontended reference path.
 * Private stack spills and PAC use the enclosing function ABI. All other
 * accesses, including the 819DF64 helper and actual slow unlock, use Bus. */
#include "vnode_getwithvid.h"
#include "page_release.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000) + UINT64_C(0x##x))
typedef struct {
    const mapper_bus *bus;
    apfs_hash_lookup_result *out;
    unsigned profile;
    jmp_buf escape;
} Host;

static _Noreturn void halt(Host *h,unsigned status,U pc,U address,U width) {
    h->out->status=status;
    h->out->stop=pc;
    h->out->missing=address;
    h->out->width=width;
    longjmp(h->escape,1);
}
static _Noreturn void boundary(Host *h,U pc) {
    halt(h,4,pc,pc,0);
}
static U rd(Host *h,U pc,U address,unsigned width) {
    U value=0;
    if(!h->bus || !h->bus->read ||
       !h->bus->read(h->bus->opaque,pc,address,width,&value))
        halt(h,1,pc,address,width);
    h->out->reads++;
    return width==8?value:value&((UINT64_C(1)<<(width*8))-1);
}
static void wr(Host *h,U pc,U address,unsigned width,U value) {
    if(width<8)value&=(UINT64_C(1)<<(width*8))-1;
    if(!h->bus || !h->bus->write ||
       !h->bus->write(h->bus->opaque,pc,address,width,value))
        halt(h,2,pc,address,width);
    h->out->writes++;
}
static U mrs(Host *h,U pc,U word) {
    U value=0;
    if(!h->bus || !h->bus->action ||
       !h->bus->action(h->bus->opaque,8,pc,word,&value))
        halt(h,3,pc,word,0);
    h->out->actions++;
    return value;
}
static U cas(Host *h,U pc,U address,unsigned width,U expected,U desired) {
    /* Profile 7 explicitly supplies serialized single-PE LSE semantics. */
    U value=rd(h,pc,address,width);
    wr(h,pc,address,width,value==expected?desired:value);
    return value;
}
static void unlock(Host *h,U vnode,U thread,U observed) {
    vm_page_release_result child;
    vm_page_release_unlock_reference(h->bus,vnode,thread,observed,
        K(81a63c4),h->profile&1,NULL,NULL,&child);
    h->out->reads+=child.reads;
    h->out->writes+=child.writes;
    h->out->actions+=child.actions;
    if(child.status || !child.returned) {
        h->out->pending=child.pending;
        halt(h,child.status?child.status:4,child.stop,child.missing,child.width);
    }
}
/* 819E840, ordinary TAILQ_REMOVE. The backlink points to the pointer
 * that names this vnode, either the list head or the predecessor's next. */
/* vfs_subr.c:351, TAILQ_REMOVE from vnode_dead_list. Its counters are
 * independent of the ordinary free list and reusable-vnode count. */
static void remove_dead(Host *h,U vnode,U prev) {
    U next=rd(h,K(819e8d8),vnode+0x10,8);
    if(next) {
        if(rd(h,K(819e8e0),next+0x18,8)!=vnode+0x10)boundary(h,K(819eaf0));
        if(rd(h,K(819e8ec),prev,8)!=vnode)boundary(h,K(819eae8));
        wr(h,K(819e8f8),next+0x18,8,prev);
        next=rd(h,K(819e8fc),vnode+0x10,8);
        prev=rd(h,K(819e8fc),vnode+0x18,8);
    }else{
        if(rd(h,K(819e96c),prev,8)!=vnode)boundary(h,K(819eae8));
        wr(h,K(819e980),K(ab86a60),8,prev);
    }
    wr(h,K(819e984),prev,8,next);
    wr(h,K(819e988),vnode+0x10,8,0);
    wr(h,K(819e988),vnode+0x18,8,0xdeadb);
    U flags=rd(h,K(819e98c),vnode+0x50,4);
    wr(h,K(819e994),vnode+0x50,4,flags&~2u);
    U dead=rd(h,K(819e99c),K(ab86b00),8);
    wr(h,K(819e9a4),K(ab86b00),8,dead-1);
    U nonreusable=rd(h,K(819e9ac),K(ab86aa8),8);
    if(flags&8) {
        nonreusable--;
        wr(h,K(819e9b8),K(ab86aa8),8,nonreusable);
    }
    if(nonreusable)boundary(h,K(819e9c0));
    int64_t count=(int64_t)rd(h,K(819e9dc),K(ab9a3f0),8);
    if(count>=(int32_t)rd(h,K(819e9e4),K(ab86a20),4) &&
       (int64_t)dead<=(int32_t)rd(h,K(819e9f4),K(ab86a18),4)) {
        int64_t reusable=(int64_t)rd(h,K(819ea04),K(ab86a10),8);
        if(reusable>(int64_t)rd(h,K(819ea0c),K(ab30780),8) ||
           count>=(int32_t)rd(h,K(819ea1c),K(aba0e84),4))boundary(h,K(819e9c0));
    }
    if(rd(h,K(819eab0),vnode+0x57,1)&1)boundary(h,K(819eab8));
}

static void remove_free(Host *h,U vnode) {
    U prev=rd(h,K(819e85c),vnode+0x18,8);
    if(prev==0xdeadb)return;
    U flags=rd(h,K(819e870),vnode+0x50,4);
    if(flags&1)boundary(h,K(819e8ac));
    if(flags&2) {
        remove_dead(h,vnode,prev);
        return;
    }
    U next=rd(h,K(819e87c),vnode+0x10,8);
    if(flags&4)boundary(h,K(819e944));
    if(next) {
        if(rd(h,K(819e888),next+0x18,8)!=vnode+0x10)boundary(h,K(819eb20));
        if(rd(h,K(819e894),prev,8)!=vnode)boundary(h,K(819eaf8));
        wr(h,K(819e8a0),next+0x18,8,prev);
        next=rd(h,K(819e8a4),vnode+0x10,8);
        prev=rd(h,K(819e8a4),vnode+0x18,8);
    }else{
        if(rd(h,K(819ea2c),prev,8)!=vnode)boundary(h,K(819eaf8));
        wr(h,K(819ea40),K(ab86a40),8,prev);
    }
    wr(h,K(819ea44),prev,8,next);
    wr(h,K(819ea48),vnode+0x10,8,0);
    wr(h,K(819ea48),vnode+0x18,8,0xdeadb);
    U count=rd(h,K(819ea50),K(ab9a400),8);
    wr(h,K(819ea58),K(ab9a400),8,count-1);
    U reusable=rd(h,K(819eaa4),K(ab86a10),8);
    wr(h,K(819eaac),K(ab86a10),8,reusable-1);
    if(rd(h,K(819eab0),vnode+0x57,1)&1)boundary(h,K(819eab8));
}

int vnode_remove_free_reference(const mapper_bus *bus,U vnode,U return_pc,
                                apfs_hash_lookup_result *out) {
    if(!out)return 4;
    memset(out,0,sizeof(*out));
    Host h={.bus=bus,.out=out,.profile=7};
    if(!setjmp(h.escape)) {
        remove_free(&h,vnode);
        out->returned=1;
        out->stop=return_pc;
    }
    return (int)out->status;
}

static void unage(Host *h,U vnode) {
    U lock=K(abec9f8);
    U thread=mrs(h,K(819e118),UINT64_C(0xd538d081));
    U depth=rd(h,K(819e11c),thread+0x1a8,4);
    wr(h,K(819e124),thread+0x1a8,4,depth+1);
    if(rd(h,K(819e130),lock,8))halt(h,3,K(819e198),UINT64_C(0xd503205f),0);
    if(cas(h,K(819e138),lock,8,0,thread))boundary(h,K(819e19c));
    remove_free(h,vnode);
    wr(h,K(802fb90),lock,8,0);
    thread=mrs(h,K(802fb94),UINT64_C(0xd538d088));
    depth=rd(h,K(802fb98),thread+0x1a8,4);
    if(!depth)boundary(h,K(802fbc0));
    wr(h,K(802fba4),thread+0x1a8,4,depth-1);
    /* The caller still holds its vnode spin lock. */
    if(depth==1)boundary(h,K(802fbac));
}

/* 819DF64(vnode, vid, 0x828). Locking and unlock remain in the caller. */
static U get_locked(Host *h,U vnode,U vid) {
    (void)mrs(h,K(819dfac),UINT64_C(0xd538d096));
    U flags=rd(h,K(819dfd8),vnode+0x58,2);
    if(flags&0x10) {
        if(rd(h,K(819dfe4),vnode+0x70,2)==8)return 2;
        if(!rd(h,K(819dff0),vnode+0xe0,8))return 2;
    }
    if(flags&7)boundary(h,K(819e000));
    if(rd(h,K(819e0c4),vnode+0x74,4)!=(uint32_t)vid)return 2;
    uint8_t hits=(uint8_t)(rd(h,K(819e0d8),vnode+0x5b,1)+1);
    wr(h,K(819e0e4),vnode+0x5b,1,hits);
    if(hits>24 || ((rd(h,K(819e0f0),vnode+0x57,1)&4) && hits>=6)){
        wr(h,K(819e104),vnode+0x5b,1,0);
        if(rd(h,K(819e108),vnode+0x18,8)!=0xdeadb)unage(h,vnode);
    }
    U count=rd(h,K(819e15c),vnode+0x64,4);
    wr(h,K(819e164),vnode+0x64,4,count+1);
    return 0;
}
int vnode_getwithvid_reference(const mapper_bus *bus,U vnode,U vid,
    U return_pc,unsigned profile,apfs_hash_lookup_result *out) {
    if(!out)return 4;
    memset(out,0,sizeof(*out));
    Host h={.bus=bus,.out=out,.profile=profile};
    if(!setjmp(h.escape)) {
        if(profile!=7)halt(&h,3,K(81a6320),profile,0);
        U thread=mrs(&h,K(81a6340),UINT64_C(0xd538d093));
        U token=rd(&h,K(81a6344),thread+0x4a0,4);
        U depth=rd(&h,K(81a6348),thread+0x1a8,4);
        wr(&h,K(81a6350),thread+0x1a8,4,depth+1);
        U observed=cas(&h,K(81a635c),vnode+8,8,0,token|UINT64_C(0x30000000));
        if(observed)boundary(&h,K(81a63a4));
        U value=get_locked(&h,vnode,vid);
        token=rd(&h,K(81a637c),thread+0x4a0,4);
        observed=cas(&h,K(81a6384),vnode+8,4,token,0);
        if(observed!=token)unlock(&h,vnode,thread,observed);
        out->value=value;
        out->stop=return_pc;
        out->returned=1;
    }
    return (int)out->status;
}
