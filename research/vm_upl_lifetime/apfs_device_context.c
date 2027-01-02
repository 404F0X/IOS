/* 21G93 VFS context create/release and validated threads_ro accessors.
 * The stock allocator and typed free execute on the caller's own Bus. */
#include "apfs_device.h"
#include "../typed_heap/iomalloc_allocator.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus *b;apfs_query_result *r;jmp_buf j;} H;
static _Noreturn void halt(H *h,unsigned s,U pc,U a,U n) {
    h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->j,1);
}
static U get(H *h,U pc,U a,unsigned n) {
    U v=0;
    if(!h->b || !h->b->read || !h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);
    h->r->reads++;return n==8?v:v&((UINT64_C(1)<<(n*8))-1);
}
static void put(H *h,U pc,U a,unsigned n,U v) {
    if(n<8)v&=(UINT64_C(1)<<(n*8))-1;
    if(!h->b || !h->b->write || !h->b->write(h->b->opaque,pc,a,n,v))halt(h,2,pc,a,n);
    h->r->writes++;
}
static U thread(H *h,U pc,U word) {
    U v=0;
    if(!h->b || !h->b->action || !h->b->action(h->b->opaque,8,pc,word,&v))halt(h,3,pc,word,0);
    h->r->actions++;return v;
}
static _Noreturn void call(H *h,U pc,U target,U mask,U a,U b) {
    h->r->pending=(service_table_call){.pc=pc,.target=target,.return_pc=pc+4,
        .defined_argument_mask=mask,.arguments={a,b}};
    halt(h,4,target,target,0);
}
/* Both accessors validate the real zone3 geometry before dereferencing TRO. */
static U context(H *h,U th,int proc) {
    U p=proc?K(80909e0):K(8090b04);
    U ctx=get(h,p,th+0x3e0,8);
    U low=get(h,p+0x10,K(79d3ac0),8),high=get(h,p+0x10,K(79d3ac8),8);
    if(low>ctx || ctx>=high)goto invalid;
    U reciprocal=get(h,p+0x24,K(79d8850),4);
    if((uint32_t)((0x4000-(ctx&0x3fff))*reciprocal)>=reciprocal)goto invalid;
    U table=get(h,p+0x48,K(79d3b18),8);
    if((get(h,p+0x50,table+((ctx>>14)&UINT32_MAX)*16,2)&0x3ff)!=3)goto invalid;
    if(get(h,p+0x60,ctx,8)!=th)call(h,p+0x80,K(87332fc),3,th,ctx);
    return proc?get(h,p+0x6c,ctx+0x18,8):ctx;
invalid:
    call(h,p+0x7c,K(8733088),3,3,ctx);
}
static U allocate(H *h) {
    U zone=get(h,K(802760c),K(7ad98e0),8);
    U stats=get(h,K(802760c),K(7ad98e8),8),flags=0x8004;
    U th=thread(h,K(8027614),UINT64_C(0xd538d089));
    U cpu=get(h,K(8027618),th+0x1a0,8);
    U offset=(U)(uint32_t)(int32_t)(int16_t)get(h,K(802761c),cpu,2)<<14;
    if(!get(h,K(8027628),stats+offset+0x1c,4)) {
        zone=get(h,K(8027638),K(7ad9910),8);flags|=0x40;
    }
    U a[4]={zone,stats,flags,0};
    iomalloc_allocator_result r;
    iomalloc_zone_cache_reference(h->b,K(8088eb0),a,K(8027644),NULL,NULL,&r);
    h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;
    if(r.status || !r.returned) {
        h->r->pending=r.pending;
        halt(h,r.status?r.status:4,r.stop,r.missing,r.width);
    }
    return r.value;
}
static void release(H *h,U pointer,const upl_context_free_cpu *cpu) {
    if(!pointer)return;
    U cred=get(h,K(81d0dcc),pointer+8,8);
    if(cred+1>=2)call(h,K(81d0df0),K(84246a0),1,0,0);
    U owner=get(h,K(81d0ddc),pointer,8);
    if(owner&1) {
        U process=owner&~UINT64_C(1);
        if(process)halt(h,4,K(81d0e0c),K(81d0e0c),0);
    }
    U a[4]={K(7ad98e0),pointer,0,0};upl_context_free_result r;
    upl_context_free_reference_cpu(h->b,K(808d6a0),a,K(81d0e34),cpu,NULL,NULL,&r);
    h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;
    if(r.status || !r.returned) {
        h->r->pending=r.pending;
        halt(h,r.status?r.status:4,r.stop,r.missing,r.width);
    }
}
int apfs_device_context_reference(const mapper_bus *b,U entry,U x[31],U *sp,
    const upl_context_free_cpu *cpu,apfs_query_result *r) {
    if(!r)return 4;
    memset(r,0,sizeof(*r));H h={.b=b,.r=r};
    if(setjmp(h.j))return (int)r->status;
    if(!x || !sp)halt(&h,4,entry,entry,0);
    U result=0;
    if(entry==K(81d0c30)) {
        U source=x[0],destination=allocate(&h);
        if(!source)source=context(&h,thread(&h,K(8090b00),UINT64_C(0xd538d080)),0);
        U owner=get(&h,K(81d0c64),source,8),cred=get(&h,K(81d0c64),source+8,8);
        put(&h,K(81d0c68),destination,8,owner);put(&h,K(81d0c68),destination+8,8,cred);
        cred=get(&h,K(81d0c6c),source+8,8);
        if(cred+1>=2)call(&h,K(81d0c7c),K(84231e4),1,cred,0);
        result=destination;
    } else if(entry==K(81d0db0))release(&h,x[0],cpu);
    else if(entry==K(8090af4))result=context(&h,thread(&h,K(8090b00),UINT64_C(0xd538d080)),0);
    else if(entry==K(80909d4))result=context(&h,x[0],1);
    else halt(&h,4,entry,entry,0);
    x[0]=r->value=result;r->stop=x[30];r->returned=1;return 0;
}
