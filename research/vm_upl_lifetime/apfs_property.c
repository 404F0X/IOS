/* Resume the ordinary APFS feature/device-characteristics property reads.
 * entry is A15DB40 or A15DE00. The same Bus holds the live IOCTL frames,
 * media object, actual vtable declarations and separately published plane.
 * Stop before OSSymbol's string entry 85C191C; its return is not supplied. */
#include "apfs_device.h"
#include <setjmp.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus *b;apfs_query_result *r;jmp_buf escape;} Host;
static _Noreturn void halt(Host *h,unsigned s,U pc,U a,U n){
    h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->escape,1);
}
static U rd(Host *h,U pc,U a,unsigned n){
    U v=0;if(!h->b || !h->b->read || !h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);
    h->r->reads++;return v;
}
static void wr(Host *h,U pc,U a,U v){
    if(!h->b || !h->b->write || !h->b->write(h->b->opaque,pc,a,8,v))halt(h,2,pc,a,8);
    h->r->writes++;
}
int apfs_property_reference(const mapper_bus *b,U entry,U x[31],U *sp,
    const upl_context_free_cpu *cpu,apfs_query_result *r){
    (void)cpu;
    if(!r || !x || !sp)return 4;
    *r=(apfs_query_result){0};Host h={.b=b,.r=r};if(setjmp(h.escape))return (int)r->status;
    U delta;
    if(entry==K(a15db40))delta=0;
    else if(entry==K(a15de00))delta=0x2c0;
    else halt(&h,4,entry,entry,0);
    x[2]=rd(&h,entry,x[9],8);
    x[16]=rd(&h,K(a15db44)+delta,x[0],8);
    x[17]=(x[0]&UINT64_C(0xffffffffffff))|UINT64_C(0xcda1000000000000);
    x[17]=0x130;x[16]+=x[17];
    x[8]=rd(&h,K(a15db5c)+delta,x[16],8);x[9]=x[16];
    x[1]=delta?K(76ff5c2):K(76fef84);x[3]=3;
    x[17]=(x[9]&UINT64_C(0xffffffffffff))|UINT64_C(0xa20f000000000000);
    x[30]=K(a15db7c)+delta;
    if(x[8]!=K(85fa138)){
        r->pending=(service_table_call){.pc=K(a15db78)+delta,.target=x[8],.return_pc=x[30],
            .defined_argument_mask=15,.arguments={x[0],x[1],x[2],x[3]}};
        halt(&h,4,x[8],x[8],0);
    }
    *sp-=0x40;
    wr(&h,K(85fa13c),*sp,x[24]);wr(&h,K(85fa13c),*sp+8,x[23]);
    wr(&h,K(85fa140),*sp+0x10,x[22]);wr(&h,K(85fa140),*sp+0x18,x[21]);
    wr(&h,K(85fa144),*sp+0x20,x[20]);wr(&h,K(85fa144),*sp+0x28,x[19]);
    wr(&h,K(85fa148),*sp+0x30,x[29]);wr(&h,K(85fa148),*sp+0x38,x[30]);
    x[29]=*sp+0x30;x[20]=x[3];x[21]=x[2];x[19]=x[1];x[23]=x[0];
    x[16]=rd(&h,K(85fa160),x[0],8);
    x[17]=(x[0]&UINT64_C(0xffffffffffff))|UINT64_C(0xcda1000000000000);
    x[17]=0x118;x[16]+=x[17];x[8]=rd(&h,K(85fa178),x[16],8);x[9]=x[16];
    x[17]=(x[9]&UINT64_C(0xffffffffffff))|UINT64_C(0x37a5000000000000);x[30]=K(85fa18c);
    if(x[8]!=K(85fa78c)){
        r->pending=(service_table_call){.pc=K(85fa188),.target=x[8],.return_pc=x[30],
            .defined_argument_mask=3,.arguments={x[0],x[1]}};
        halt(&h,4,x[8],x[8],0);
    }
    *sp-=0x20;
    wr(&h,K(85fa790),*sp,x[20]);wr(&h,K(85fa790),*sp+8,x[19]);
    wr(&h,K(85fa794),*sp+0x10,x[29]);wr(&h,K(85fa794),*sp+0x18,x[30]);
    x[29]=*sp+0x10;x[19]=x[0];x[0]=x[1];x[30]=K(85fa7a8);
    r->value=x[0];r->stop=K(85c191c);return 0;
}
