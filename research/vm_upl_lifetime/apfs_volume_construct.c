/* 21G93 A7CB8F0: ordinary volume constructor through A7CBA98.
 * Allocations execute the existing data-heap allocator on this Bus. Its
 * finite heap/CPU/magazine inventory is an explicit input, not native stock.
 * Nested function scratch is private; the live outer frame is materialized.
 */
#include "apfs_volume.h"
#include "../typed_heap/iomalloc_allocator.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus *b;apfs_query_result *r;U *x,*sp;jmp_buf j;} H;
static _Noreturn void stop(H*h,unsigned s,U pc,U a,U n){
    h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->j,1);
}
static U rd(H*h,U pc,U a,unsigned n){
    U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))stop(h,1,pc,a,n);
    h->r->reads++;return n==8?v:v&((UINT64_C(1)<<(8*n))-1);
}
static void wr(H*h,U pc,U a,unsigned n,U v){
    if(n<8)v&=(UINT64_C(1)<<(8*n))-1;
    if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))stop(h,2,pc,a,n);
    h->r->writes++;
}
static U add(H*h,U pc,U a,unsigned n,U v){U old=rd(h,pc,a,n);wr(h,pc,a,n,old+v);return old;}
static _Noreturn void boundary(H*h,U pc){stop(h,4,pc,pc,0);}
static void validate(H*h,U volume,U type,U ret){
    h->x[30]=ret;
    if((((uint32_t)type|0x40000000U)>>30)==1 && (type&0xffff)==2){h->x[0]=0;return;}
    U object=rd(h,K(a7cbe04),volume,8);
    h->x[0]=rd(h,K(a7cbe08),object+0x180,8);
    h->x[1]=K(798b0aa);h->x[2]=0x5d;h->x[30]=K(a7cbe1c);
    h->r->pending=(service_table_call){.pc=K(a7cbe18),.target=K(a70e978),
        .return_pc=K(a7cbe1c),.defined_argument_mask=7,
        .arguments={h->x[0],h->x[1],h->x[2]}};
    boundary(h,K(a70e978));
}
static U allocate(H*h,U n,U ret){
    U args[4]={K(7ad5e60),n,0x31004,0};
    iomalloc_allocator_result child;
    iomalloc_zone_cache_reference(h->b,K(8026c54),args,K(85ed4f4),NULL,NULL,&child);
    h->r->reads+=child.reads;h->r->writes+=child.writes;h->r->actions+=child.actions;
    if(child.status||!child.returned){
        h->r->pending=child.pending;
        stop(h,child.status?child.status:4,child.stop,
             child.missing?child.missing:child.stop,child.width);
    }
    if(child.value)(void)add(h,K(85ed500),K(aba38a8),8,n);
    h->x[0]=child.value;h->x[30]=ret;return child.value;
}
/* The existing fsnode module keeps mtxinit private. This is that same
 * 802BBFC algorithm, with the permanent-group and slow-ref boundaries. */
static void mutex_init(H*h,U address,U group){
    U bits=rd(h,K(802bc08),group+4,4);
    wr(h,K(802bc10),address,4,0x22000000);wr(h,K(802bc10),address+4,4,bits);
    wr(h,K(802bc14),address+8,8,0);
    (void)add(h,K(802bc20),group+0x10,4,1);
    U flags=rd(h,K(802bc24),group+4,4);
    if(flags>>31){
        U old=add(h,K(802bc2c),group,4,1);
        if((uint32_t)(old+UINT32_C(0xf0000001))<=UINT32_C(0xf0000001)){
            h->r->pending=(service_table_call){.pc=K(802bc4c),.target=K(8738138),
                .return_pc=K(802bc50),.defined_argument_mask=1,.arguments={group}};
            boundary(h,K(8738138));
        }
    }
}
static void ranges(H*h,U p){
    for(unsigned i=0;i<4;i++)wr(h,K(a7a7658),p+0x10+8*i,8,0);
    wr(h,K(a7a765c),p+0x30,8,0);
    wr(h,K(a7a7660),p,8,0);wr(h,K(a7a7660),p+8,8,0);
    wr(h,K(a7a7668),p+0x2c,4,0x20);
    U buffer=allocate(h,0x200,K(a7a7674));
    if(!buffer)boundary(h,K(a7a76ec));
    (void)add(h,K(a7a7684),K(ae14de0),8,0x200);
    wr(h,K(a7a7688),p,8,buffer);wr(h,K(a7a7690),p+0x28,4,1);
    buffer=allocate(h,8,K(a7a769c));
    U count=rd(h,K(a7a76a0),p+0x28,4),bytes=count<<3;
    if(!buffer)boundary(h,K(a7a7710));
    (void)add(h,K(a7a76ac),K(ae14de0),8,bytes);wr(h,K(a7a76b0),p+0x18,8,buffer);
    buffer=allocate(h,bytes,K(a7a76b8));
    bytes=rd(h,K(a7a76b8),p+0x28,4)<<3;
    if(!buffer)boundary(h,K(a7a7748));
    (void)add(h,K(a7a76c4),K(ae14de0),8,bytes);wr(h,K(a7a76c8),p+0x20,8,buffer);
    U group=rd(h,K(a7a76d4),K(ae14ce8),8);
    (void)rd(h,K(a7a76dc),K(ae14ce0),8);
    mutex_init(h,p+8,group);
    h->x[0]=0;h->x[30]=K(a7cb9dc);
}
static void run(H*h){
    U *x=h->x,volume=x[0],sp=*h->sp-0x40;
    *h->sp=sp;
    const unsigned regs[8]={24,23,22,21,20,19,29,30};
    for(unsigned i=0;i<8;i++)wr(h,K(a7cb8f4)+4*(i/2),sp+8*i,8,x[regs[i]]);
    x[29]=sp+0x30;x[19]=volume;
    U header=rd(h,K(a7cb90c),volume+0x38,8);x[21]=header;
    const U pcs[3]={K(a7cb910),K(a7cb920),K(a7cb934)};
    const U rets[3]={K(a7cb918),K(a7cb92c),K(a7cb940)};
    for(unsigned i=0;i<3;i++){
        x[1]=rd(h,pcs[i],header+0x74+4*i,4);validate(h,volume,x[1],rets[i]);x[20]=x[0];
    }
    U flags=rd(h,K(a7cb960),header+0x38,8);
    if(flags&0x20){x[1]=rd(h,K(a7cb968),header+0x410,4);validate(h,volume,x[1],K(a7cb974));x[20]=x[0];flags=rd(h,K(a7cb97c),header+0x38,8);}
    if(flags&0x40){x[1]=rd(h,K(a7cb984),header+0x414,4);validate(h,volume,x[1],K(a7cb990));x[20]=x[0];}
    U ptr=allocate(h,0x800,K(a7cb9a0));if(!ptr)boundary(h,K(a7cba20));
    x[22]=K(ae14de0);(void)add(h,K(a7cb9b0),x[22],8,0x800);
    wr(h,K(a7cb9b4),volume+0x2090,8,ptr);
    ptr=allocate(h,0x80,K(a7cb9c0));if(!ptr)boundary(h,K(a7cba44));
    (void)add(h,K(a7cb9c8),x[22],8,0x80);wr(h,K(a7cb9cc),volume+0x20a8,8,ptr);
    ranges(h,volume+0x2100);
    wr(h,K(a7cba88),volume+0xc0,8,header);
    U object=rd(h,K(a7cba8c),volume,8);x[8]=rd(h,K(a7cba90),object+0x180,8);
    wr(h,K(a7cba94),volume+0xd0,8,x[8]);
    h->r->value=x[0];h->r->stop=K(a7cba98);
}
int apfs_volume_construct_reference(const mapper_bus*b,U x[31],U*sp,
    const upl_context_free_cpu*cpu,apfs_query_result*r){
    (void)cpu;if(!r)return 4;memset(r,0,sizeof(*r));
    H h={.b=b,.r=r,.x=x,.sp=sp};
    if(!setjmp(h.j)){
        if(!x||!sp)boundary(&h,K(a7cb8f0));
        run(&h);
    }
    return (int)r->status;
}
