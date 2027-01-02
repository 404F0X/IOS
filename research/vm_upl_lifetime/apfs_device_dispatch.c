/* 21G93 VNOP_IOCTL/spec_ioctl ordinary VBLK geometry dispatch.
 * The caller frames are real Bus storage: the driver and the return half
 * share them. Pointer authentication follows the existing inactive-PAC
 * software CPU ABI; no pointer is substituted from a recorded result. */
#include "apfs_device.h"
#include <setjmp.h>

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus *b;apfs_query_result *r;jmp_buf escape;} Host;
static _Noreturn void fault(Host *h,unsigned s,U pc,U a,U n){
    h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;
    longjmp(h->escape,1);
}
static U rd(Host *h,U pc,U a,unsigned n){
    U v=0;
    if(!h->b || !h->b->read || !h->b->read(h->b->opaque,pc,a,n,&v))fault(h,1,pc,a,n);
    h->r->reads++;return n==8?v:v&((UINT64_C(1)<<(n*8))-1);
}
static void wr(Host *h,U pc,U a,unsigned n,U v){
    if(n<8)v&=(UINT64_C(1)<<(n*8))-1;
    if(!h->b || !h->b->write || !h->b->write(h->b->opaque,pc,a,n,v))fault(h,2,pc,a,n);
    h->r->writes++;
}
static void edge(Host *h,U pc){fault(h,4,pc,pc,0);}
static void context(Host *h,U entry,U x[31],U *sp,const upl_context_free_cpu *cpu){
    apfs_query_result r;
    int status=apfs_device_context_reference(h->b,entry,x,sp,cpu,&r);
    h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;
    if(status || !r.returned){h->r->pending=r.pending;fault(h,r.status?r.status:4,r.stop,r.missing,r.width);}
}
int apfs_device_dispatch_reference(const mapper_bus *bus,U x[31],U *sp,
    const upl_context_free_cpu *cpu,apfs_query_result *out){
    if(!out || !x || !sp)return 4;
    *out=(apfs_query_result){0};Host h={.b=bus,.r=out};
    if(setjmp(h.escape))return (int)out->status;
    *sp-=0x60;
    wr(&h,K(81d3108),*sp+0x30,8,x[22]);wr(&h,K(81d3108),*sp+0x38,8,x[21]);
    wr(&h,K(81d310c),*sp+0x40,8,x[20]);wr(&h,K(81d310c),*sp+0x48,8,x[19]);
    wr(&h,K(81d3110),*sp+0x50,8,x[29]);wr(&h,K(81d3110),*sp+0x58,8,x[30]);
    x[29]=*sp+0x50;x[20]=x[3];x[19]=x[2];x[22]=x[1];x[21]=x[0];
    wr(&h,K(81d3128),*sp+0x20,8,0);
    if(!x[4]){x[30]=K(81d3134);context(&h,K(8090af4),x,sp,cpu);x[4]=x[0];}
    if(!x[4])edge(&h,K(81d3154));
    x[8]=rd(&h,K(81d313c),x[4],8)&~UINT64_C(1);
    if(!x[8])edge(&h,K(81d3154));
    x[8]=rd(&h,K(81d3148),x[8]+0x66a,1);
    if(x[8]&1)edge(&h,K(81d3160));
    if(x[22]!=0x40046418 && x[22]!=0x40086419 && x[22]!=0x4004644c &&
       x[22]!=0x4004641d && x[22]!=0x4004644f && x[22]!=0x40046456)edge(&h,K(81d317c));
    if(x[22]==0x4004644f){
        x[8]=rd(&h,K(81d3188),K(aba0e60),8);
        if(x[8]==x[21])edge(&h,K(81d3194));
    }
    x[8]=K(ab313e8);
    wr(&h,K(81d31bc),*sp,8,x[8]);wr(&h,K(81d31bc),*sp+8,8,x[21]);
    wr(&h,K(81d31c0),*sp+0x10,8,x[22]);wr(&h,K(81d31c0),*sp+0x18,8,x[19]);
    wr(&h,K(81d31c4),*sp+0x20,4,x[20]);wr(&h,K(81d31c8),*sp+0x28,8,x[4]);
    x[8]=rd(&h,K(81d31cc),x[21]+0xd0,8);
    x[9]=(U)(int64_t)(int32_t)rd(&h,K(81d31d4),K(ab313e8),4);
    x[8]=rd(&h,K(81d31d8),x[8]+x[9]*8,8);
    x[0]=*sp;x[17]=0x307a;x[30]=K(81d31e8);
    if(x[8]!=K(81dfc80))edge(&h,K(81d31e4));
    *sp-=0x30;
    wr(&h,K(81dfc88),*sp+0x10,8,x[20]);wr(&h,K(81dfc88),*sp+0x18,8,x[19]);
    wr(&h,K(81dfc8c),*sp+0x20,8,x[29]);wr(&h,K(81dfc8c),*sp+0x28,8,x[30]);
    x[29]=*sp+0x20;x[19]=x[0];
    x[8]=rd(&h,K(81dfc98),x[0]+0x28,8);
    if(!x[8])edge(&h,K(81dfcb8));
    x[8]=rd(&h,K(81dfca0),x[8],8);x[0]=x[8]&~UINT64_C(1);
    if(!x[0])edge(&h,K(81dfcb8));
    x[30]=K(81dfcb0);context(&h,K(80909d4),x,sp,cpu);x[4]=x[0];
    if(!x[4])edge(&h,K(81dfcb8));
    x[8]=rd(&h,K(81dfcc4),x[19]+8,8);x[8]+=0x78;
    x[16]=rd(&h,K(81dfcc8),x[8],8);
    x[17]=(x[8]&UINT64_C(0xffffffffffff))|UINT64_C(0x26e000000000000);
    x[0]=rd(&h,K(81dfcd8),x[16]+0x18,4);
    x[8]=rd(&h,K(81dfcdc),x[8]-8,2);
    if(x[8]!=3)edge(&h,K(81dfce8));
    x[8]=x[0]>>24;x[9]=K(ab3bb78);x[10]=0x38;x[8]=x[9]+x[8]*x[10];
    x[8]=rd(&h,K(81dfd3c),x[8]+0x18,8);
    x[1]=rd(&h,K(81dfd40),x[19]+0x10,8);x[2]=rd(&h,K(81dfd40),x[19]+0x18,8);
    x[3]=rd(&h,K(81dfd44),x[19]+0x20,4);x[17]=0x495f;x[30]=K(81dfd50);
    if(x[8]!=K(a15f35c))edge(&h,K(81dfd4c));
    out->stop=x[8];out->value=x[0];return 0;
}
int apfs_device_dispatch_return(const mapper_bus *bus,U x[31],U *sp,
    const upl_context_free_cpu *cpu,apfs_query_result *out){
    (void)cpu;
    if(!out || !x || !sp)return 4;
    *out=(apfs_query_result){0};Host h={.b=bus,.r=out};
    if(setjmp(h.escape))return (int)out->status;
    if(!(uint32_t)x[0]){
        x[8]=rd(&h,K(81dfd54),x[19]+0x10,8);x[9]=0x80046418;
        if(x[8]!=0x40046418 && x[8]!=0x40086419 && x[8]!=0x4004644c &&
           x[8]!=0x4004641d && x[8]!=0x4004644f && x[8]!=0x40046456)edge(&h,K(81dfd64));
        x[0]=0;
    }
    x[29]=rd(&h,K(81dfd94),*sp+0x20,8);x[30]=rd(&h,K(81dfd94),*sp+0x28,8);
    x[20]=rd(&h,K(81dfd98),*sp+0x10,8);x[19]=rd(&h,K(81dfd98),*sp+0x18,8);*sp+=0x30;
    if(x[30]!=K(81d31e8))edge(&h,K(81dfda0));
    x[29]=rd(&h,K(81d31e8),*sp+0x50,8);x[30]=rd(&h,K(81d31e8),*sp+0x58,8);
    x[20]=rd(&h,K(81d31ec),*sp+0x40,8);x[19]=rd(&h,K(81d31ec),*sp+0x48,8);
    x[22]=rd(&h,K(81d31f0),*sp+0x30,8);x[21]=rd(&h,K(81d31f0),*sp+0x38,8);*sp+=0x60;
    out->stop=x[30];out->value=x[0];out->returned=1;return 0;
}
