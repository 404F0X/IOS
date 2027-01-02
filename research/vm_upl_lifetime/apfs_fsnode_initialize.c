/* Actual target APFS fsnode constructor, with PC-aware persistent accesses. */
#include "apfs_fsnode_initialize.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;apfs_fsnode_initialize_result*r;unsigned profile;
 service_table_invoke_fn invoke;void*opaque;jmp_buf j;} H;
static void stop(H*h,unsigned st,U pc,U a,U n){h->r->status=st;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->j,1);}
static U rd(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))stop(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(n*8))-1):v;}
static void wr(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(n*8))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))stop(h,2,pc,a,n);h->r->writes++;}
static U add(H*h,U pc,U a,unsigned n,U delta){if(!(h->profile&1))stop(h,3,pc,pc,n);U old=rd(h,pc,a,n);wr(h,pc,a,n,old+delta);return old;}
static U callee_return(H*h,U pc,U target,U ret,U a,U b,U c,unsigned mask){
 h->r->pending=(service_table_call){.pc=pc,.target=target,.return_pc=ret,.defined_argument_mask=mask,.arguments={a,b,c}};h->r->calls++;
 service_table_callee_result v={.status=4,.stop=target,.missing=target};if(h->invoke)h->invoke(h->opaque,&h->r->pending,&v);
 if(v.status||!v.returned)stop(h,v.status?v.status:4,v.stop?v.stop:target,v.missing,v.width);
 if(pc==K(808de30) && target==K(8088eb0)){
  memset(&h->r->pending,0,sizeof(h->r->pending));
  return v.value;
 }
 stop(h,4,ret,ret,0);
 return 0;
}
static void callee(H*h,U pc,U target,U a,U b,U c,unsigned mask){callee_return(h,pc,target,pc+4,a,b,c,mask);}
static void refgroup(H*h,U pc,U group){
 U previous=add(h,pc,group,4,1);
 if((uint32_t)(previous+UINT32_C(0xf0000001))<=UINT32_C(0xf0000001))
  callee(h,pc==K(802bc2c) ? K(802bc4c) : pc==K(802d30c) ? K(802d330) : K(802d3b0),
         K(8738138),group,0,0,1);
}
/* lck_rw_init and lck_rw_alloc_init have the same store sequence. */
static void rwinit_at(H*h,U pc,U address,U group,U attr){
 U bits=rd(h,pc,attr?attr:K(79d1cc0),4);
 U tag=rd(h,pc+0x18,K(700da10),8);
 wr(h,pc+0x1c,address,8,tag);
 wr(h,pc+0x20,address+8,2,0);
 wr(h,pc+0x24,address+0xa,2,0x42^((bits>>15)&2));
 wr(h,pc+0x28,address+0xc,4,0);
 (void)add(h,pc+0x34,group+0x14,4,1);
 U flags=rd(h,pc+0x38,group+4,4);
 if(flags>>31)refgroup(h,pc+0x40,group);
}
static void rwinit(H*h,U address,U group,U attr){
 rwinit_at(h,K(802d350),address,group,attr);
}
static void mtxinit(H*h,U address,U group){
 U bits=rd(h,K(802bc08),group+4,4);
 wr(h,K(802bc10),address,4,0x22000000);wr(h,K(802bc10),address+4,4,bits);wr(h,K(802bc14),address+8,8,0);
 (void)add(h,K(802bc20),group+0x10,4,1);
 U flags=rd(h,K(802bc24),group+4,4);if(flags>>31)refgroup(h,K(802bc2c),group);
}
static void run(H*h,U entry,const U x[31]){
 if(entry==K(802d334)){
  rwinit(h,x[0],x[1],x[2]);
  h->r->value=x[0];
  h->r->stop=x[30];
  h->r->returned=1;
  return;
 }
 if(entry==K(802d294)){
  (void)rd(h,K(802760c),K(7ad6fe0),8);
  (void)rd(h,K(802760c),K(7ad6fe8),8);
  stop(h,4,K(8027614),K(8027614),0);
 }
 if(entry==K(802d2bc)){
  rwinit_at(h,K(802d2cc),x[0],x[19],x[20]);
  h->r->value=x[0];
  h->r->stop=x[30];
  h->r->returned=1;
  return;
 }
 U node;
 if(entry==K(a708e00)){
  U zone=rd(h,K(a708e04),K(ae14d20),8),z=rd(h,K(808de24),zone,8),stats=rd(h,K(808de24),zone+8,8);
  node=callee_return(h,K(808de30),K(8088eb0),K(a708e0c),z,stats,0,7);
 }else if(entry==K(a708e0c)){
  node=x[0];
 }else{
  stop(h,4,entry,entry,0);
  return;
 }
 h->r->fsnode=node;if(!node)stop(h,4,K(a708fd4),K(a708fd4),0);
 wr(h,K(a708e14),node+0x1a4,4,0);
 for(unsigned n=0;n<15;n++){
  U off=0xf4-n*0x10,pc=K(a708e1c)+n*4;
  wr(h,pc,node+off,8,0);wr(h,pc,node+off+8,8,0);
 }
 wr(h,K(a708e5c),node+4,8,0);wr(h,K(a708e5c),node+0xc,8,0);
 for(unsigned n=0;n<5;n++){
  U off=0x184-n*0x20,pc=K(a708e60)+n*4;
  for(unsigned j=0;j<4;j++)wr(h,pc,node+off+j*8,8,0);
 }
 (void)add(h,K(a708e80),K(ae14de0),8,0x1a8);
 wr(h,K(a708e84),h->r->sp+0x28,8,node);wr(h,K(a708e90),node,4,0x1a80103);
 U grp=rd(h,K(a708e9c),K(ae14cf0),8),attr=rd(h,K(a708ea4),K(ae14ce0),8);rwinit(h,node+0xa0,grp,attr);
 grp=rd(h,K(a708eb0),K(ae14cf0),8);attr=rd(h,K(a708eb4),K(ae14ce0),8);rwinit(h,node+0x170,grp,attr);
 grp=rd(h,K(a708ec0),K(ae14cf0),8);attr=rd(h,K(a708ec4),K(ae14ce0),8);rwinit(h,node+0x180,grp,attr);
 grp=rd(h,K(a708ed4),K(ae14ce8),8);(void)rd(h,K(a708ed8),K(ae14ce0),8);mtxinit(h,node+0x198,grp);
 U flags=rd(h,K(a708ee0),node+0x98,8);flags|=UINT64_C(1)<<44;wr(h,K(a708ee8),node+0x98,8,flags);
 h->r->flags=flags;h->r->stop=K(a708eec);h->r->reached_boundary=1;
}
int apfs_fsnode_initialize_reference(const mapper_bus*b,U entry,const U x[31],U sp,unsigned profile,service_table_invoke_fn invoke,void*opaque,apfs_fsnode_initialize_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));H h={.b=b,.r=r,.profile=profile,.invoke=invoke,.opaque=opaque};r->sp=sp;
 if(!setjmp(h.j)){if(!x)stop(&h,4,entry,entry,0);if(profile!=7)stop(&h,3,entry,profile,0);run(&h,entry,x);}return(int)r->status;
}



