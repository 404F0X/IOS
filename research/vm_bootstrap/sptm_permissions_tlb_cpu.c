/* Complete the actual writer after its own dispatcher restores and RETABs. */
#include "sptm_permissions_tlb_cpu.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
typedef struct {const mapper_bus*b;sptm_permissions_tlb_cpu_result*r;sptm_permissions_tlb_state s;U base;jmp_buf fault;} H;
#define S(x) (h->base+UINT64_C(0x##x))
static void stop(H*h,unsigned status,U pc,U a,U n){h->r->status=status;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->fault,1);}
static U read_word(H*h,U pc,U a){U v;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,8,&v))stop(h,1,pc,a,8);h->r->reads++;return v;}
static U action(H*h,unsigned kind,U pc,U word,U operand,U modifier){U value=modifier;h->r->actions++;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,kind,pc,operand,&value))stop(h,3,pc,word,0);return value;}
int vm_sptm_permissions_tlb_cpu_state_at_reference(const mapper_bus*b,U base,U entry,const sptm_permissions_tlb_state*input,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_permissions_tlb_cpu_result*r,sptm_permissions_tlb_state*out){
 if(!r)return 4;
 memset(r,0,sizeof(*r));H storage={.b=b,.r=r,.base=base};H*h=&storage;
 vm_sptm_permissions_tlb_state_at_reference(b,base,entry,input,ret,profile,invoke,opaque,r,&h->s);
 if(r->dispatch.returned&&r->status==4&&r->stop==base+0x87840&&h->s.sp_known){
  r->stage=3;r->status=0;r->stop=0;r->missing=0;r->width=0;
  if(!setjmp(h->fault)){
   (void)action(h,11,S(87840),UINT64_C(0xd5033b9f),UINT64_C(0xd5033b9f),0);
   (void)action(h,11,S(87844),UINT64_C(0xd5033fdf),UINT64_C(0xd5033fdf),0);
   U a=read_word(h,S(87848),h->s.sp+0x20),v=read_word(h,S(87848),h->s.sp+0x28);h->s.x[29]=a;h->s.x[30]=v;
   a=read_word(h,S(8784c),h->s.sp+0x10);v=read_word(h,S(8784c),h->s.sp+0x18);h->s.x[20]=a;h->s.x[19]=v;
   h->s.sp+=0x30;
   const U restored=UINT64_C(0x60180000);h->s.known_mask=(h->s.known_mask&~restored)|(input->known_mask&restored);
   U next=profile==8?action(h,18,S(87854),UINT64_C(0xd65f0fff),h->s.x[30],h->s.sp):ret;
   if(next!=ret)stop(h,4,next,next,0);
   r->stage=4;r->value=h->s.x[0];r->returned=1;r->stop=next;
  }
 }
 if(out)*out=h->s;
 return(int)r->status;
}
