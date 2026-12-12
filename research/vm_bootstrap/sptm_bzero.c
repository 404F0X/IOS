/* Actual SPTM 6DCB4/6DCBC veneers and 6B9E0 bzero.
 * The allocator's zero_page and pmap_boot_data's DC ZVA contract supply
 * reusable algorithms; every access/action here uses this image's own PC. */
#include "sptm_bzero.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
#define S(x) (h->base+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;sptm_bzero_result*r;U base;jmp_buf fault;} H;
static void stop(H*h,unsigned s,U pc,U a,U n){h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->fault,1);}
static void wr(H*h,U pc,U a,unsigned n){if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,0))stop(h,2,pc,a,n);h->r->writes++;}
/* One original STP/STNP Q0,Q0: public 8-byte memory beats, in address order. */
static void vector_pair(H*h,U pc,U a){for(unsigned j=0;j<4;j++)wr(h,pc,a+j*8,8);}
static void zva(H*h,U operand){
 U out=0;
 if(!h->b||!h->b->action||!h->b->action(h->b->opaque,10,S(6ba24),operand,&out)){
  if(out==2)stop(h,2,S(6ba24),operand&~UINT64_C(63),64);
  stop(h,3,S(6ba24),UINT64_C(0xd50b7423),0);
 }
 h->r->actions++;
}
static void zero(H*h,U p,U n){
 if(n<64){
  while(n>=8){wr(h,S(6bb04),p,8);p+=8;n-=8;}
  while(n){wr(h,S(6bb18),p,1);p++;n--;}
  return;
 }
 const unsigned large=n>=0x8000;
 vector_pair(h,large?S(6ba04):S(6bac0),p);
 vector_pair(h,large?S(6ba08):S(6bac4),p+32);
 U q=(p+64)&~UINT64_C(63),end=p+n,remaining=end-(q+64);
 if(end>q+64)for(;;){
  if(large)zva(h,q);
  else{vector_pair(h,S(6bae0),q);vector_pair(h,S(6bae4),q+32);}
  q+=64;U old=remaining;remaining-=64;if(old<=64)break;
 }
 q+=remaining;
 vector_pair(h,large?S(6ba38):S(6baf8),q);
 vector_pair(h,large?S(6ba3c):S(6bafc),q+32);
}
static U pauth(H*h,unsigned kind,U pc,U word,U operand,U sp){U out=sp;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,kind,pc,operand,&out))stop(h,3,pc,word,0);h->r->actions++;return out;}
int vm_sptm_bzero_at_reference(const mapper_bus*b,U image_base,U entry,const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_bzero_result*r){
 (void)invoke;(void)opaque;
 memset(r,0,sizeof(*r));H state={.b=b,.r=r,.base=image_base};H*h=&state;if(setjmp(h->fault))return(int)r->status;
 if(entry!=S(6b9e0)&&entry!=S(6dcb4)&&entry!=S(6dcbc))stop(h,4,entry,entry,0);
 if(entry==S(6dcbc)){
  if(x[1]>x[2]){
   /* The real B.HI leaves this closure with the original LR untouched. */
   r->pending=(service_table_call){.pc=S(6dcc4),.target=S(6dcd8),.return_pc=x[30],.arguments={x[0],x[1],x[2]},.defined_argument_mask=7};
   stop(h,4,S(6dcd8),S(6dcd8),0);
  }
  if((x[30]^(x[30]<<1))&(UINT64_C(1)<<62))stop(h,3,S(6dcd0),UINT64_C(0xd4388e20),0);
 }
 if(profile!=7&&profile!=8)stop(h,3,S(6b9e0),UINT64_C(0xd503237f),0);
 U signed_lr=profile==8?pauth(h,17,S(6b9e0),UINT64_C(0xd503237f),x[30],sp):x[30];
 zero(h,x[0],x[1]);r->value=x[0];
 if(profile==8){U pc=h->base+(x[1]<64?0x6bb24:x[1]<0x8000?0x6bb00:0x6ba40);r->stop=pauth(h,18,pc,UINT64_C(0xd65f0fff),signed_lr,sp);if(r->stop!=ret)stop(h,4,r->stop,r->stop,0);}
 else r->stop=ret;
 r->returned=1;return 0;
}
int vm_sptm_bzero_reference(const mapper_bus*b,U entry,const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_bzero_result*r){
 return vm_sptm_bzero_at_reference(b,UINT64_C(0xfffffff027000000),entry,x,sp,ret,profile,invoke,opaque,r);
}
