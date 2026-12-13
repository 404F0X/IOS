/* Actual89028 descriptor mapping after the same recipient's table reserve. */
#include "sptm_boot_layout_commit.h"
#include "sptm_boot_tables.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
typedef struct {const mapper_bus*b;sptm_boot_layout_commit_result*r;
 service_table_invoke_fn invoke;void*opaque;U base,x[31],sp,nzcv,known;
 unsigned profile,nzcv_known;jmp_buf fault;} H;
#define S(x) (h->base+UINT64_C(0x##x))
static void halt(H*h,unsigned status,U pc,U a,U n){h->r->status=status;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->fault,1);}
static U get(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);h->r->reads++;return n==8?v:v&((UINT64_C(1)<<(8*n))-1);}
static void cmp(H*h,U a,U b){U v=a-b;h->nzcv=((v>>63)<<3)|((v==0)<<2)|((a>=b)<<1)|((((a^b)&(a^v))>>63)&1);h->nzcv_known=1;}
static void commit(H*h){
 U*x=h->x;x[0]=get(h,S(89070),x[20]-12,8);x[1]=get(h,S(89074),x[20]-20,8);x[2]=get(h,S(89078),x[20]-4,4);x[3]=16;x[4]=0;x[30]=S(89088);h->known|=UINT64_C(0x4000001f);
 h->r->commit_calls++;h->r->pages_requested+=x[2];sptm_boot_tables_result r;sptm_boot_tables_state s;
 vm_sptm_boot_tables_state_at_reference(h->b,h->base,S(8810c),x,h->sp,S(89088),h->profile,h->invoke,h->opaque,&r,&s);
 h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;
 memcpy(x,s.x,sizeof(h->x));h->known=s.known_mask;h->sp=s.sp;h->nzcv=s.nzcv;h->nzcv_known=s.nzcv_known;
 if(r.status||!r.returned){h->r->pending=r.pending;halt(h,r.status?r.status:4,r.stop,r.missing,r.width);}
 if(!s.sp_known||r.stop!=S(89088))halt(h,4,r.stop,r.stop,0);
}
static void run(H*h){
 U*x=h->x;x[8]=get(h,S(89028),S(a5410),4);x[21]=S(a53f8);x[24]=S(59000);x[23]=S(5b000);x[27]=S(a5000);x[25]=get(h,S(89040),h->sp+0x28,8);h->known|=UINT64_C(0xba00100);
 if(x[8]){
  x[19]=0;x[20]=S(a543c);h->known|=UINT64_C(0x180000);
  for(;;){
   x[9]=get(h,S(89068),x[20],1);h->known|=UINT64_C(0x200);
   if(!(x[9]&4)){commit(h);x[8]=get(h,S(8908c),S(a5410),4);h->known|=UINT64_C(0x100);}
   x[19]++;x[20]+=40;h->r->processed++;cmp(h,x[19],x[8]);
   if(x[19]>=x[8])break;
  }
 }
 h->r->value=x[0];h->r->stop=S(89094);
}
int vm_sptm_boot_layout_commit_state_at_reference(const mapper_bus*b,U base,U entry,const sptm_boot_allocate_state*input,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_boot_layout_commit_result*r,sptm_boot_allocate_state*out){
 if(!r)return 4;
 memset(r,0,sizeof(*r));if(out)memset(out,0,sizeof(*out));H storage={.b=b,.r=r,.invoke=invoke,.opaque=opaque,.base=base,.profile=profile};H*h=&storage;
 if(input){memcpy(h->x,input->x,sizeof(h->x));h->known=input->known_mask;h->sp=input->sp;h->nzcv=input->nzcv;h->nzcv_known=input->nzcv_known;}
 if(!setjmp(h->fault)){
  if(profile!=7&&profile!=8)halt(h,3,entry,profile,0);
  U required=UINT64_C(0x3ff80000);if(entry!=S(89028)||!input||!input->sp_known||(h->known&required)!=required)halt(h,4,entry,entry,0);
  run(h);
 }
 if(out){memcpy(out->x,h->x,sizeof(h->x));out->known_mask=h->known;out->sp=h->sp;out->sp_known=1;out->nzcv=h->nzcv;out->nzcv_known=h->nzcv_known;}
 return(int)r->status;
}
