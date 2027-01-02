/* SPTM75E14 constructor: actual7604C..760F0 shared-metadata publication.
 * Source globals are caller inputs; their allocator/IO producers precede this ABI. */
#include "sptm_shared_args.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define S(x) (UINT64_C(0xfffffff027000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;sptm_shared_args_result*r;jmp_buf escape;} H;
static void halt(H*h,unsigned status,U pc,U a,U n){h->r->status=status;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->escape,1);}
static U get(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);h->r->reads++;return n==4?(unsigned)v:v;}
static void put(H*h,U pc,U a,unsigned n,U v){if(n==4)v=(unsigned)v;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))halt(h,2,pc,a,n);h->r->writes++;}
static void pair(H*h,U pc,U a,U x,U y){put(h,pc,a,8,x);put(h,pc,a+8,8,y);}
static void shared(H*h){
 sptm_shared_args_result*r=h->r;U*x=r->registers,a=r->args;
 /* Public ABI/version and the public PA/VA translation row descriptors. */
 x[9]=3;put(h,S(76050),a+0xd0,4,x[9]);
 x[9]=S(a5a58);x[10]=S(a5a60);pair(h,S(76064),a+0xd8,x[9],x[10]);
 /* Physical/virtual extent, root PA and dense metadata table. */
 x[9]=get(h,S(76068),x[20]+0xb40,8);x[10]=get(h,S(76070),S(5bb48),8);pair(h,S(76074),a+0xe8,x[9],x[10]);
 x[9]=get(h,S(76078),x[19]+0x228,8);x[10]=get(h,S(76080),S(a5e20),8);pair(h,S(76084),a+0xf8,x[9],x[10]);
 x[9]=get(h,S(7608c),S(5bb30),8);x[10]=get(h,S(76094),S(594e0),8);pair(h,S(76098),a+0x108,x[9],x[10]);
 /* Sparse-table pointer is Args+130, distinct from IO ranges at+138. */
 x[9]=S(5c758);x[10]=get(h,S(760a8),S(594c8),4);r->sparse_count=x[10];put(h,S(760ac),a+0x128,4,x[10]);
 x[10]=get(h,S(760b4),S(594d0),8);r->sparse_table=x[10];x[11]=get(h,S(760bc),S(59130),8);r->io_ranges=x[11];pair(h,S(760c0),a+0x130,x[10],x[11]);
 x[10]=get(h,S(760c8),S(59138),4);r->io_count=x[10];put(h,S(760cc),a+0x140,4,x[10]);
 /* Static exported objects, not host-resolved callback results. */
 x[10]=S(9c014);pair(h,S(760d8),a+0x118,x[9],0);x[9]=S(59280);pair(h,S(760e4),a+0x148,x[10],x[9]);
 x[9]=10;put(h,S(760ec),a+0x158,4,x[9]);r->stop=S(760f0);
}
int vm_sptm_shared_args_reference(const mapper_bus*b,U entry,const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_shared_args_result*r){
 (void)ret;(void)invoke;(void)opaque;if(!r)return 4;memset(r,0,sizeof(*r));if(x)memcpy(r->registers,x,sizeof(r->registers));r->sp=sp;r->value=r->registers[0];r->args=r->registers[8]-0x58;r->shared=r->args+0xd0;H h={.b=b,.r=r};
 if(!setjmp(h.escape)){if(profile!=7)halt(&h,3,entry,profile,0);if(entry!=S(7604c))halt(&h,4,entry,entry,0);shared(&h);}return(int)r->status;
}
