/* Structured real chosen/property -> copy -> source erasure producer. */
#include "sptm_boot_entropy.h"
#include "sptm_io_ranges.h"
#include "sptm_debug_header.h"
#include "sptm_main_bootargs.h"
#include "sptm_bzero.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
typedef struct {const mapper_bus*b;sptm_boot_entropy_result*r;U base;service_table_invoke_fn invoke;void*opaque;jmp_buf escape;} H;
#define S(x) (h.base+UINT64_C(0x##x))
static void halt(H*h,unsigned s,U pc,U a,U n){h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->escape,1);}
static U rd(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);h->r->reads++;return n==4?(U)(unsigned)v:v;}
static void wr(H*h,U pc,U a,U v){if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,8,v))halt(h,2,pc,a,8);h->r->writes++;}
static U pac(H*h,unsigned kind,U pc,U word,U value,U sp){U out=sp;h->r->actions++;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,kind,pc,value,&out))halt(h,3,pc,word,0);return out;}
static void pending(H*h,U pc,U target,U argument){service_table_call*c=&h->r->pending;*c=(service_table_call){.pc=pc,.target=target,.return_pc=pc+4,.arguments={argument},.defined_argument_mask=1};service_table_callee_result r={.status=4,.stop=target,.missing=target};if(h->invoke)h->invoke(h->opaque,c,&r);halt(h,r.status?r.status:4,r.stop?r.stop:target,r.missing?r.missing:target,r.width);}
int vm_sptm_boot_entropy_reference(const mapper_bus*b,U entry,const U input[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_boot_entropy_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));H h={.b=b,.r=r,.base=entry-0x751f0,.invoke=invoke,.opaque=opaque};U x[31]={0};if(input)memcpy(x,input,sizeof(x));
 if(!setjmp(h.escape)){
  if(profile!=8)halt(&h,3,entry,profile,0);
  U local=sp-0x60;x[30]=pac(&h,17,S(751f0),0xd503237f,x[30],sp);
  wr(&h,S(751f8),local+0x30,x[22]);wr(&h,S(751f8),local+0x38,x[21]);wr(&h,S(751fc),local+0x40,x[20]);wr(&h,S(751fc),local+0x48,x[19]);wr(&h,S(75200),local+0x50,x[29]);wr(&h,S(75200),local+0x58,x[30]);
  x[29]=local+0x50;x[19]=x[2];x[20]=x[1];x[21]=x[0];r->destination=x[19];r->capacity=x[20];wr(&h,S(75214),local+0x28,0);
  x[22]=S(58000);x[0]=rd(&h,S(7521c),S(589a0),8);x[2]=S(e14f);x[3]=local+0x28;x[1]=0;x[30]=S(75234);
  sptm_io_ranges_result lookup;vm_sptm_io_ranges_at_reference(b,h.base,S(72440),x,local,S(75234),profile,invoke,opaque,&lookup);r->reads+=lookup.reads;r->writes+=lookup.writes;r->actions+=lookup.actions;
  if(lookup.status||!lookup.returned){r->pending=lookup.pending;halt(&h,lookup.status?lookup.status:4,lookup.stop,lookup.missing,lookup.width);}
  if((unsigned)lookup.value!=1){wr(&h,S(752d8),local,S(6c4c));pending(&h,S(752e4),S(94a84),S(6c2f));}
  wr(&h,S(7523c),local+0x20,0);if(!b->write||!b->write(b->opaque,S(75240),local+0x1c,4,0))halt(&h,2,S(75240),local+0x1c,4);r->writes++;
  x[8]=rd(&h,S(75244),S(589a0),8);x[0]=rd(&h,S(75248),local+0x28,8);r->chosen=x[0];x[4]=rd(&h,S(7524c),x[8],8);x[5]=rd(&h,S(7524c),x[8]+8,8);x[2]=local+0x20;x[3]=local+0x1c;x[1]=x[21];x[30]=S(75260);
  sptm_debug_header_result property;vm_sptm_debug_header_at_reference(b,h.base,S(726a0),x,local,S(75260),profile,invoke,opaque,&property);r->reads+=property.reads;r->writes+=property.writes;r->actions+=property.actions;
  if(property.status||!property.returned){r->pending=property.pending;halt(&h,property.status?property.status:4,property.stop,property.missing,property.width);}
  if((unsigned)property.value!=1){wr(&h,S(752f0),local,S(6c4c));wr(&h,S(752f0),local+8,x[21]);pending(&h,S(752fc),S(94a84),S(6c67));}
  x[22]=rd(&h,S(75268),local+0x20,8);x[21]=rd(&h,S(7526c),local+0x1c,4);r->seed=x[22];r->seed_size=x[21];
  if(!x[22]||!x[21]||x[21]>x[20]){wr(&h,S(752bc),local+8,x[22]);wr(&h,S(752bc),local+16,x[21]);wr(&h,S(752c0),local,S(6c4c));pending(&h,S(752cc),S(94a84),S(6c87));}
  x[0]=x[19];x[1]=x[22];x[2]=x[21];x[30]=S(75290);U q[64]={0};sptm_main_bootargs_result move;
  vm_sptm_memmove_at_reference(b,h.base,S(6dc28),x,q,local,0,S(75290),profile,invoke,opaque,&move);r->reads+=move.reads;r->writes+=move.writes;r->actions+=move.actions;
  if(move.status||!move.returned){r->pending=move.pending;halt(&h,move.status?move.status:4,move.stop,move.missing,move.width);}r->copied=x[21];
  x[0]=x[22];x[1]=x[21];x[30]=S(7529c);sptm_bzero_result zero;
  vm_sptm_bzero_at_reference(b,h.base,S(6dcb4),x,local,S(7529c),profile,invoke,opaque,&zero);r->reads+=zero.reads;r->writes+=zero.writes;r->actions+=zero.actions;
  if(zero.status||!zero.returned){r->pending=zero.pending;halt(&h,zero.status?zero.status:4,zero.stop,zero.missing,zero.width);}r->cleared=x[21];r->value=x[21];
  (void)rd(&h,S(752a0),local+0x50,8);U signed_lr=rd(&h,S(752a0),local+0x58,8);(void)rd(&h,S(752a4),local+0x40,8);(void)rd(&h,S(752a4),local+0x48,8);(void)rd(&h,S(752a8),local+0x30,8);(void)rd(&h,S(752a8),local+0x38,8);
  r->stop=pac(&h,18,S(752b0),0xd65f0fff,signed_lr,sp);if(r->stop!=ret)halt(&h,4,r->stop,r->stop,0);r->returned=1;
 }
 return(int)r->status;
}
