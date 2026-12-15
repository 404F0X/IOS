/* Real ordinary-file producer of the field read at A709510. */
#include "apfs_source_link.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus *b;apfs_vnode_prepare_result *r;jmp_buf j;} Host;
static void stop(Host *h,unsigned status,U pc,U a,unsigned n){
 h->r->status=status;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->j,1);
}
static U rd(Host *h,U pc,U a,unsigned n){
 U v=0;
 if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))stop(h,1,pc,a,n);
 h->r->reads++;
 return n<8?v&((UINT64_C(1)<<(8*n))-1):v;
}
static void wr(Host *h,U pc,U a,unsigned n,U v){
 if(n<8)v&=(UINT64_C(1)<<(8*n))-1;
 if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))stop(h,2,pc,a,n);
 h->r->writes++;
}
static void pending(Host *h,U pc,U target,U ret,U a0,U a1,U mask){
 h->r->pending=(service_table_call){.pc=pc,.target=target,.return_pc=ret,
  .arguments={a0,a1},.defined_argument_mask=mask};
 stop(h,4,target,target,0);
}
int apfs_source_link_reference(const mapper_bus *b,const U x[31],U sp,
 unsigned profile,apfs_vnode_prepare_result *r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));Host h={.b=b,.r=r};
 if(setjmp(h.j))return (int)r->status;
 if(!x)stop(&h,4,K(a742d10),K(a742d10),0);
 if(profile!=7)stop(&h,3,K(a742d10),profile,0);
 U mode=rd(&h,K(a742d10),x[21]+0x88,2);
 if((mode&0xf000)==0x8000){
  U count=rd(&h,K(a742d20),x[21]+0x70,4);
  if((int32_t)count>=2){
   U other=rd(&h,K(a742d2c),sp+0x38,8);
   if(other)pending(&h,K(a742d38),K(a7ae8b0),K(a742d3c),x[21],other,3);
   U vnode=rd(&h,K(a742d3c),x[24],8);
   pending(&h,K(a742d40),K(818b3f4),K(a742d44),vnode,0,1);
  }
 }
 U vnode=rd(&h,K(a742d44),x[24],8);
 wr(&h,K(81d1cc4),vnode+0x72,2,25);
 vnode=rd(&h,K(a742d50),x[24],8);
 wr(&h,K(a742d54),x[21]+0x20,8,vnode);
 r->value=vnode;r->node=x[21];r->source_inode=x[21];r->stop=K(a742d58);
 return (int)r->status;
}
