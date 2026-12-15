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
/* 819DF64(vnode, vid, 0x828). Locking and unlock remain in the caller.
 * Reclaim/drain sleeps and removal of linked vnodes are strict boundaries. */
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
        if(rd(h,K(819e108),vnode+0x18,8)!=0xdeadb)boundary(h,K(819e118));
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
