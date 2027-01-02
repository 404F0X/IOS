/* IOService.cpp:455 and IORegistryEntry.cpp:201, bound to 21G93 words.
 * Native C string operations are independent of the original ARM strlen,
 * strlcpy and memcpy instructions used by the comparison executor. */
#include "apfs_plane.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus *b;apfs_query_result *r;
    service_table_invoke_fn invoke;void *opaque;jmp_buf j;} H;
static _Noreturn void halt(H *h,unsigned s,U pc,U a,U n) {
    h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->j,1);
}
static U get(H *h,U pc,U a,unsigned n) {
    U v=0;
    if(!h->b || !h->b->read || !h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);
    h->r->reads++;return v;
}
static void put(H *h,U pc,U a,unsigned n,U v) {
    if(!h->b || !h->b->write || !h->b->write(h->b->opaque,pc,a,n,v))halt(h,2,pc,a,n);
    h->r->writes++;
}
static U length(H *h,U source) {
    U n=0;while(get(h,K(7fc68d0),source+n,1))n++;return n;
}
static U copy(H *h,U destination,U source,U capacity) {
    U n=length(h,source),copied=capacity?(n<capacity-1?n:capacity-1):0;
    for(U i=0;i<copied;i++)put(h,K(7fc0a50),destination+i,1,get(h,K(7fc0a50),source+i,1));
    if(capacity)put(h,K(812602c),destination+copied,1,0);
    return n;
}
static U symbol(H *h,U pc,U name) {
    h->r->pending=(service_table_call){.pc=pc,.target=K(85c191c),.return_pc=pc+4,
        .defined_argument_mask=1,.arguments={name}};
    service_table_callee_result r={.status=4,.stop=K(85c191c),.missing=K(85c191c)};
    if(h->invoke)h->invoke(h->opaque,&h->r->pending,&r);
    if(r.status || !r.returned)halt(h,r.status?r.status:4,r.stop,r.missing,r.width);
    memset(&h->r->pending,0,sizeof(h->r->pending));return r.value;
}
int apfs_plane_reference(const mapper_bus *b,U entry,U x[31],U *sp,
    service_table_invoke_fn invoke,void *opaque,apfs_query_result *r) {
    if(!r)return 4;
    memset(r,0,sizeof(*r));H h={.b=b,.r=r,.invoke=invoke,.opaque=opaque};
    if(setjmp(h.j))return (int)r->status;
    if(!x || !sp)halt(&h,4,entry,entry,0);
    if(entry==K(861a2a0) || entry==K(85fdd6c)) {
        U source=x[0];
        if(entry==K(861a2a0)) {*sp-=0x50;source=K(70a32be);x[30]=K(861a2c8);}
        *sp-=0x80;x[29]=*sp+0x70;
        U guard=get(&h,K(85fdd94),K(ab4d000),8);
        put(&h,K(85fdd98),*sp+0x38,8,guard);
        for(unsigned i=0;i<6;i++)put(&h,K(85fdda0),*sp+i*8,8,0);
        copy(&h,*sp,source,0x21);
        U n=length(&h,*sp);
        U first=symbol(&h,K(85fddc8),*sp);
        if(n>0x30 || 0x30-n<=0xb)halt(&h,4,K(85fe0ec),K(85fe0ec),0);
        x[19]=first;
        U suffix=*sp+n;
        const U sources[4]={K(70a321b),K(70a3227),K(70acedc),K(70aefce)};
        const unsigned capacities[4]={12,11,5,9},registers[4]={20,21,22,24};
        const U pcs[4]={K(85fde00),K(85fde20),K(85fde40),K(85fde60)};
        for(unsigned i=0;i<4;i++) {
            copy(&h,suffix,sources[i],capacities[i]);
            x[registers[i]]=symbol(&h,pcs[i],*sp);
        }
        x[0]=x[24];x[23]=suffix;r->stop=K(85fde68);
    } else if(entry==K(85fe04c)) {
        put(&h,K(85fe04c),x[23]+0x10,8,x[19]);
        put(&h,K(85fe04c),x[23]+0x18,8,x[20]);
        put(&h,K(85fe050),x[23]+0x20,8,x[21]);
        put(&h,K(85fe050),x[23]+0x28,8,x[22]);
        put(&h,K(85fe054),x[23]+0x30,8,x[24]);
        x[0]=x[20]=K(aba21a0);r->stop=K(85fe064);
    } else if(entry==K(861a2c8)) {
        x[8]=K(aba4000);put(&h,K(861a2cc),K(aba4290),8,x[0]);r->stop=K(861a2d0);
    } else halt(&h,4,entry,entry,0);
    r->value=x[0];return 0;
}
