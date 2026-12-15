/* Exact 21G93 ordinary ubc_setsize path; each Bus access keeps its KC PC. */
#include "ubc_setsize.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000) + UINT64_C(0x##x))

typedef struct {
    const mapper_bus *bus;
    ubc_setsize_result *result;
    jmp_buf escape;
} Host;

static _Noreturn void stop(Host *h, unsigned status, U pc, U address, U width){
    h->result->status=status;
    h->result->stop=pc;
    h->result->missing=address;
    h->result->width=width;
    longjmp(h->escape,1);
}

static _Noreturn void boundary(Host *h, U pc){
    stop(h,4,pc,pc,0);
}

static U read_at(Host *h, U pc, U address, unsigned n){
    U value=0;
    const mapper_bus *b=h->bus;
    if(!b || !b->read || !b->read(b->opaque,pc,address,n,&value))
        stop(h,1,pc,address,n);
    h->result->reads++;
    return n==8 ? value : value&((UINT64_C(1)<<(8*n))-1);
}

static void write_at(Host *h, U pc, U address, U value){
    const mapper_bus *b=h->bus;
    if(!b || !b->write || !b->write(b->opaque,pc,address,8,value))
        stop(h,2,pc,address,8);
    h->result->writes++;
}

/* Return the 84AF298 errno; the public 84AF69C wrapper converts it to bool. */
static U setsize(Host *h, U vnode, U size){
    if(size>>63)return 0x16; /* 84AF2B4 -> 84AF304 */
    if(!vnode)return 2;
    if(read_at(h,K(84af2bc),vnode+0x70,2)!=1)return 2;
    U ubc=read_at(h,K(84af2cc),vnode+0x78,8);
    if(!ubc)return 2;
    U old=read_at(h,K(84af2e4),ubc+0x20,8);
    /* W2 is zero at 84AF6A8, so 84AF2E8 always selects this write. */
    write_at(h,K(84af320),ubc+0x20,size);
    if((int64_t)old>(int64_t)size)boundary(h,K(84af32c));
    if((int64_t)old<(int64_t)size){
        /* 84AF3BC: vnode_notify(vnode, NOTE_EXTEND=4). Its empty-list
         * branch returns before TPIDR, vnode locking or callback calls. */
        if(read_at(h,K(81ad4e4),vnode+0x90,8))boundary(h,K(81ad4ec));
    }
    return 0;
}

int ubc_setsize_reference(const mapper_bus *bus, U vnode, U size,
    U return_pc, unsigned profile, ubc_setsize_result *result){
    if(!result)return 4;
    memset(result,0,sizeof(*result));
    Host h={.bus=bus,.result=result};
    if(setjmp(h.escape))return (int)result->status;
    if(profile!=7)stop(&h,3,K(84af69c),profile,0);
    result->value=setsize(&h,vnode,size)==0;
    result->stop=return_pc;
    result->returned=1;
    return 0;
}
