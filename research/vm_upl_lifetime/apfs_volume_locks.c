/* Ordinary volume lock initialization, 21G93 A7CBA98..A7CBD9C. */
#include "apfs_volume.h"
#include "apfs_fsnode_initialize.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;apfs_query_result*r;U*x;U sp;jmp_buf j;} H;
static _Noreturn void stop(H*h,unsigned status,U pc,U a,U n){
    h->r->status=status;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->j,1);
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
static U add(H*h,U pc,U a,U n,U v){U old=rd(h,pc,a,(unsigned)n);wr(h,pc,a,(unsigned)n,old+v);return old;}
static void group_ref(H*h,U pc,U group,U call){
    U old=add(h,pc,group,4,1);
    if((uint32_t)(old+UINT32_C(0xf0000001))<=UINT32_C(0xf0000001)){
        h->r->pending=(service_table_call){.pc=call,.target=K(8738138),
            .return_pc=call+4,.defined_argument_mask=1,.arguments={group}};
        stop(h,4,K(8738138),K(8738138),0);
    }
}
static void mutex_init(H*h,U address,U group){
    U bits=rd(h,K(802bc08),group+4,4);
    wr(h,K(802bc10),address,4,0x22000000);wr(h,K(802bc10),address+4,4,bits);
    wr(h,K(802bc14),address+8,8,0);
    (void)add(h,K(802bc20),group+0x10,4,1);
    if(rd(h,K(802bc24),group+4,4)>>31)group_ref(h,K(802bc2c),group,K(802bc4c));
}
/* 8156680 lck_spin_init, including the optional group accounting. */
static void spin_init(H*h,U address,U group){
    wr(h,K(8156690),address+8,8,0x11);wr(h,K(8156694),address,8,0);
    if(group){
        (void)add(h,K(81566a4),group+8,4,1);
        if(rd(h,K(81566a8),group+4,4)>>31)group_ref(h,K(81566b0),group,K(81566d0));
    }
}
enum {MUTEX,RW,SPIN};
static void initialize(H*h,unsigned kind,U offset,U call,U group_pc){
    U*x=h->x;
    x[0]=x[19]+offset;
    U base=kind==RW?x[23]:kind==SPIN?K(ae14000):x[22];
    U field=kind==RW?0xcf0:kind==SPIN?0xcf8:0xce8;
    x[1]=rd(h,group_pc,base+field,8);
    x[2]=rd(h,call-4,x[21]+0xce0,8);x[30]=call+4;
    if(kind==MUTEX)mutex_init(h,x[0],x[1]);
    else if(kind==SPIN)spin_init(h,x[0],x[1]);
    else{
        apfs_fsnode_initialize_result part;
        apfs_fsnode_initialize_reference(h->b,K(802d334),x,h->sp,7,NULL,NULL,&part);
        h->r->reads+=part.reads;h->r->writes+=part.writes;h->r->actions+=part.actions;
        if(part.status||!part.returned){
            h->r->pending=part.pending;
            stop(h,part.status?part.status:4,part.stop,part.missing,part.width);
        }
    }
}
static void lock(H*h,unsigned kind,U offset,U pc){initialize(h,kind,offset,pc,pc-8);}
static void run(H*h){
    U*x=h->x,p=x[19];
    x[22]=K(ae14000);x[21]=K(ae14000);
    initialize(h,MUTEX,0x1f48,K(a7cbab0),K(a7cbaa4));
    const U first[][2]={
        {0x1f58,K(a7cbac4)},{0x2080,K(a7cbad8)},{0x2098,K(a7cbaec)},
        {0x1f68,K(a7cbb00)},{0x1f78,K(a7cbb14)},{0x1f88,K(a7cbb28)},
        {0x1fb8,K(a7cbb3c)},{0x1f98,K(a7cbb50)},{0x1fa8,K(a7cbb64)},
        {0x1f38,K(a7cbb78)},{0x2070,K(a7cbb8c)},{0x1fc8,K(a7cbba0)},
        {0x21c8,K(a7cbbb4)}};
    for(unsigned i=0;i<sizeof(first)/sizeof(first[0]);i++)lock(h,MUTEX,first[i][0],first[i][1]);
    x[23]=K(ae14000);
    lock(h,RW,0x1fd8,K(a7cbbcc));lock(h,RW,0x2048,K(a7cbbe0));
    lock(h,RW,0x1fe8,K(a7cbbf4));lock(h,RW,0x2210,K(a7cbc08));
    wr(h,K(a7cbc14),p+0x2228,8,0);wr(h,K(a7cbc18),p+0x2230,8,p+0x2228);
    lock(h,MUTEX,0x2248,K(a7cbc2c));lock(h,RW,0x22a8,K(a7cbc40));
    wr(h,K(a7cbc44),p+0x3ac,4,0);
    initialize(h,SPIN,0x3e8,K(a7cbc58),K(a7cbc50));
    lock(h,MUTEX,0x800,K(a7cbc68));lock(h,RW,0x1e30,K(a7cbc7c));
    lock(h,MUTEX,0x1e40,K(a7cbc90));lock(h,RW,0x1eb8,K(a7cbca4));
    lock(h,MUTEX,0x1ec8,K(a7cbcb8));lock(h,MUTEX,0x1ed8,K(a7cbccc));
    lock(h,RW,0x1ff8,K(a7cbce0));wr(h,K(a7cbce4),p+0x2008,8,0);
    lock(h,RW,0x2010,K(a7cbcf8));lock(h,RW,0x2020,K(a7cbd0c));
    wr(h,K(a7cbd10),p+0x2030,8,0);lock(h,RW,0x2038,K(a7cbd24));
    wr(h,K(a7cbd28),p+0x310,8,0);lock(h,MUTEX,0x318,K(a7cbd38));
    wr(h,K(a7cbd3c),p+0x328,8,0);lock(h,MUTEX,0x330,K(a7cbd4c));
    lock(h,RW,0x2268,K(a7cbd60));lock(h,RW,0x2278,K(a7cbd74));
    wr(h,K(a7cbd80),p+0x2288,8,0);wr(h,K(a7cbd80),p+0x2290,8,0);
    wr(h,K(a7cbd88),p+0x2298,8,0);wr(h,K(a7cbd88),p+0x22a0,8,0);
    wr(h,K(a7cbd8c),p+0x380,8,0);wr(h,K(a7cbd90),p+0x1f30,8,0);
    x[8]=0x2180;x[0]=p+0x2180;
    h->r->value=x[0];h->r->stop=K(a7cbd9c);
}
int apfs_volume_locks_reference(const mapper_bus*b,U x[31],U*sp,
    const upl_context_free_cpu*cpu,apfs_query_result*r){
    (void)cpu;if(!r)return 4;memset(r,0,sizeof(*r));
    H h={.b=b,.r=r,.x=x,.sp=sp?*sp:0};
    if(!setjmp(h.j)){
        if(!x||!sp)stop(&h,4,K(a7cba98),K(a7cba98),0);
        run(&h);
    }
    return (int)r->status;
}
