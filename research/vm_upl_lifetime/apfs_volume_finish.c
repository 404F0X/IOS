/* Hand-written ordinary filesystem constructor tail, A7CBD9C..A7CB95C.
 * No instruction interpreter and no saved output-object copy. */
#include "apfs_volume_finish.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;apfs_query_result*r;jmp_buf j;} H;
static _Noreturn void stop(H*h,unsigned s,U pc,U a,U n){
    h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->j,1);
}
static U rd(H*h,U pc,U a,unsigned n){
    U v=0;
    if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))stop(h,1,pc,a,n);
    h->r->reads++;return n==8?v:v&((UINT64_C(1)<<(8*n))-1);
}
static void wr(H*h,U pc,U a,unsigned n,U v){
    if(n<8)v&=(UINT64_C(1)<<(8*n))-1;
    if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))stop(h,2,pc,a,n);
    h->r->writes++;
}
static U add(H*h,U pc,U a,unsigned n,U v){
    U old=rd(h,pc,a,n);wr(h,pc,a,n,old+v);return old;
}
static void group_ref(H*h,U pc,U group,U call){
    U old=add(h,pc,group,4,1);
    if((uint32_t)(old+UINT32_C(0xf0000001))<=UINT32_C(0xf0000001)){
        h->r->pending=(service_table_call){.pc=call,.target=K(8738138),
            .return_pc=call+4,.defined_argument_mask=1,.arguments={group}};
        stop(h,4,K(8738138),K(8738138),0);
    }
}
static void mutex_init(H*h,U a,U group){
    U bits=rd(h,K(802bc08),group+4,4);
    wr(h,K(802bc10),a,4,0x22000000);wr(h,K(802bc10),a+4,4,bits);
    wr(h,K(802bc14),a+8,8,0);(void)add(h,K(802bc20),group+0x10,4,1);
    if(rd(h,K(802bc24),group+4,4)>>31)group_ref(h,K(802bc2c),group,K(802bc4c));
}
static void rw_init(H*h,U a,U group,U attr){
    U bits=rd(h,K(802d350),attr?attr:K(79d1cc0),4);
    U tag=rd(h,K(802d368),K(700da10),8);
    wr(h,K(802d36c),a,8,tag);wr(h,K(802d370),a+8,2,0);
    wr(h,K(802d374),a+10,2,0x42^((bits>>15)&2));wr(h,K(802d378),a+12,4,0);
    (void)add(h,K(802d384),group+0x14,4,1);
    if(rd(h,K(802d388),group+4,4)>>31)group_ref(h,K(802d390),group,K(802d3b0));
}
/* The observed %ss%d branch. snprintf writes at most 31 bytes plus NUL;
 * its signed %d argument is the 32-bit wrapped APSB index plus one. */
static void label(H*h,U v){
    if(rd(h,K(a7cbe4c),v+0x138,8))stop(h,4,K(a7cbe74),K(a7cbe74),0);
    U nx=rd(h,K(a7cbe58),v+0xd0,8),dev=rd(h,K(a7cbe5c),nx+0xc8,8);
    U name=rd(h,K(a7cbe60),dev+0x560,8),header=rd(h,K(a7cbe64),v+0xc0,8);
    uint32_t n=(uint32_t)rd(h,K(a7cbe68),header+0x24,4)+UINT32_C(1);
    unsigned used=0;U cursor=name;
    for(;;){
        U ch=rd(h,K(8497994),cursor++,1);
        if(!ch)break;
        if(used<31)wr(h,K(8497994),v+0x21f0+used++,1,ch);
    }
    if(used<31)wr(h,K(8497994),v+0x21f0+used++,1,'s');
    if(n>>31){
        if(used<31)wr(h,K(8497994),v+0x21f0+used++,1,'-');
        n=UINT32_C(0)-n;
    }
    char digits[10];unsigned count=0;
    do{digits[count++]=(char)('0'+n%10);n/=10;}while(n);
    while(count){unsigned ch=(unsigned char)digits[--count];
        if(used<31)wr(h,K(8497994),v+0x21f0+used++,1,ch);
    }
    wr(h,K(8497994),v+0x21f0+used,1,0);
}
static void run(H*h,U x[31],U*sp,const apfs_volume_finish_inputs*in){
    U v=x[19],clock=x[0];
    if(clock!=v+0x2180)stop(h,4,K(a7cbd9c),clock,0);
    U group=rd(h,K(a70a160),K(ae14ce8),8);
    (void)rd(h,K(a70a168),K(ae14ce0),8);mutex_init(h,clock,group);
    int64_t hour=(in->clock_seconds/INT64_C(3600))*INT64_C(3600);
    wr(h,K(a70a1a4),clock+0x10,8,(U)hour);
    /* 7956210 contains little-endian {3600u,24u}. */
    wr(h,K(a70a1b0),clock+0x18,8,UINT64_C(0x1800000e10));
    if(!in->allocation_return){
        h->r->pending=(service_table_call){.pc=K(a70a1b8),.target=K(85ed4c4),
            .return_pc=K(a70a1bc),.defined_argument_mask=1,.arguments={192}};
        stop(h,4,K(85ed4c4),K(85ed4c4),0);
    }
    (void)add(h,K(85ed500),K(aba38a8),8,192);
    (void)add(h,K(a70a1cc),K(ae14de0),8,192);
    wr(h,K(a70a1d0),clock+0x20,8,in->allocation_return);
    wr(h,K(a70a1d0),clock+0x28,8,0);
    label(h,v);
    group=rd(h,K(a7cbdb8),x[22]+0xce8,8);
    (void)rd(h,K(a7cbdbc),x[21]+0xce0,8);mutex_init(h,v+0x22c8,group);
    group=rd(h,K(a7cbdc4),x[23]+0xcf0,8);
    U attr=rd(h,K(a7cbdc8),x[21]+0xce0,8);
    rw_init(h,v+0x22b8,group,attr);
    /* Restore the live outer constructor frame, including the original LR. */
    x[0]=0;
    const unsigned regs[8]={29,30,20,19,22,21,24,23};
    const unsigned offsets[8]={0x30,0x38,0x20,0x28,0x10,0x18,0,8};
    for(unsigned i=0;i<8;i++)x[regs[i]]=rd(h,K(a7cb94c)+4*(i/2),*sp+offsets[i],8);
    *sp+=0x40;h->r->value=0;h->r->stop=x[30];h->r->returned=1;
}
int apfs_volume_finish_reference(const mapper_bus*b,U x[31],U*sp,
    const upl_context_free_cpu*cpu,const apfs_volume_finish_inputs*in,apfs_query_result*r){
    (void)cpu;if(!r)return 4;memset(r,0,sizeof(*r));H h={.b=b,.r=r};
    if(!setjmp(h.j)){
        if(!x||!sp||!in)stop(&h,4,K(a7cbd9c),K(a7cbd9c),0);
        run(&h,x,sp,in);
    }
    return (int)r->status;
}
int apfs_volume_complete_reference(const mapper_bus*b,U x[31],U*sp,
    const upl_context_free_cpu*cpu,const apfs_volume_finish_inputs*in,apfs_query_result*r){
    if(!r)return 4;
    int status=apfs_volume_start_reference(b,x,sp,cpu,r);
    if(status||r->stop!=K(a7cbd9c))return status;
    apfs_query_result tail;
    status=apfs_volume_finish_reference(b,x,sp,cpu,in,&tail);
    tail.reads+=r->reads;tail.writes+=r->writes;tail.actions+=r->actions;
    *r=tail;return status;
}
