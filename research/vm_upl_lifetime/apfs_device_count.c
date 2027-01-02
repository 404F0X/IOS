/* APFS default block-count callback, real IOCTL and actual media accessor. */
#include "apfs_device_count.h"
#include <setjmp.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus *b;apfs_query_result *r;jmp_buf escape;} Host;
static _Noreturn void halt(Host *h,unsigned s,U pc,U a,U n){
    h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->escape,1);
}
static U rd(Host *h,U pc,U a,unsigned n){
    U v=0;if(!h->b || !h->b->read || !h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);
    h->r->reads++;return n==8?v:v&((UINT64_C(1)<<(8*n))-1);
}
static void wr(Host *h,U pc,U a,unsigned n,U v){
    if(n<8)v&=(UINT64_C(1)<<(8*n))-1;
    if(!h->b || !h->b->write || !h->b->write(h->b->opaque,pc,a,n,v))halt(h,2,pc,a,n);
    h->r->writes++;
}
static void merge(Host *h,const apfs_query_result *r){
    h->r->reads+=r->reads;h->r->writes+=r->writes;h->r->actions+=r->actions;
    if(r->status){h->r->pending=r->pending;halt(h,r->status,r->stop,r->missing,r->width);}
}
static void context(Host *h,U pc,U x[31],U *sp,const upl_context_free_cpu *cpu){
    apfs_query_result r;apfs_device_context_reference(h->b,pc,x,sp,cpu,&r);merge(h,&r);
    if(!r.returned)halt(h,4,r.stop,r.stop,0);
}
int apfs_device_count_reference(const mapper_bus *b,U x[31],U *sp,
    const upl_context_free_cpu *cpu,apfs_query_result *r){
    if(!r || !x || !sp)return 4;
    *r=(apfs_query_result){0};Host h={.b=b,.r=r};if(setjmp(h.escape))return (int)r->status;
    x[8]=rd(&h,K(a6fa780),x[19]+0x4d8,8);x[8]=rd(&h,K(a6fa784),x[8]+8,8);
    x[0]=x[19];x[17]=0x307a;x[30]=K(a6fa794);
    if(x[8]!=K(a6fa498)){
        r->pending=(service_table_call){.pc=K(a6fa790),.target=x[8],
            .return_pc=x[30],.defined_argument_mask=1,.arguments={x[0]}};
        halt(&h,4,x[8],x[8],0);
    }
    *sp-=0x50;
    wr(&h,K(a6fa4a0),*sp+0x30,8,x[20]);wr(&h,K(a6fa4a0),*sp+0x38,8,x[19]);
    wr(&h,K(a6fa4a4),*sp+0x40,8,x[29]);wr(&h,K(a6fa4a4),*sp+0x48,8,x[30]);
    x[29]=*sp+0x40;x[20]=x[0];wr(&h,K(a6fa4b0),x[29]-0x18,8,0);
    x[0]=0;x[30]=K(a6fa4bc);context(&h,K(81d0c30),x,sp,cpu);x[19]=x[0];
    x[0]=rd(&h,K(a6fa4c0),x[20],8);x[2]=x[29]-0x18;x[1]=0x40086419;
    x[3]=0;x[4]=x[19];x[30]=K(a6fa4dc);
    apfs_query_result part;apfs_device_dispatch_reference(b,x,sp,cpu,&part);merge(&h,&part);
    if(part.stop!=K(a15f35c))halt(&h,4,part.stop,part.stop,0);
    apfs_device_media_reference(b,x,sp,cpu,&part);merge(&h,&part);
    if(!part.returned || part.stop!=K(81dfd50))halt(&h,4,part.stop,part.stop,0);
    apfs_device_dispatch_return(b,x,sp,cpu,&part);merge(&h,&part);
    if(!part.returned || part.stop!=K(a6fa4dc))halt(&h,4,part.stop,part.stop,0);
    if((uint32_t)x[0]){
        /* Error formatting is outside the ordinary read-only success chain. */
        x[8]=rd(&h,K(a6fa4e0),x[20]+8,8);
        halt(&h,4,x[8]?K(a6fa4e8):K(a6fa510),x[8]?K(a6fa4e8):K(a6fa510),0);
    }
    x[20]=rd(&h,K(a6fa508),x[29]-0x18,8);x[0]=x[19];x[30]=K(a6fa584);
    context(&h,K(81d0db0),x,sp,cpu);x[0]=x[20];
    x[29]=rd(&h,K(a6fa588),*sp+0x40,8);x[30]=rd(&h,K(a6fa588),*sp+0x48,8);
    x[20]=rd(&h,K(a6fa58c),*sp+0x30,8);x[19]=rd(&h,K(a6fa58c),*sp+0x38,8);*sp+=0x50;
    if(x[30]!=K(a6fa794))halt(&h,4,K(a6fa594),x[30],0);
    wr(&h,K(a6fa794),x[19]+0x510,8,x[0]);r->value=x[0];r->stop=APFS_DEVICE_COUNT_END;return 0;
}
