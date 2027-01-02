/* Actual73878..73914: consume BootKC-rs twice, derive/clear workspace and
 * publish its pointer fields. Query and bzero execute their existing C bodies. */
#include "sptm_boot_workspace.h"
#include "sptm_debug_header.h"
#include "sptm_bzero.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define S(x) (h->base+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;sptm_boot_workspace_result*r;unsigned profile;
 service_table_invoke_fn invoke;void*opaque;U base;jmp_buf escape;} H;
static void halt(H*h,unsigned s,U pc,U a,U n){h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->escape,1);}
static U rd(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);h->r->reads++;return v;}
static void wr(H*h,U pc,U a,U v){if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,8,v))halt(h,2,pc,a,8);h->r->writes++;}
static U required(H*h,U x[31],U sp,U pc){
 x[0]=S(677f);x[1]=1;x[30]=pc+4;sptm_debug_header_result r;
 vm_sptm_debug_header_at_reference(h->b,h->base,S(72858),x,sp,pc+4,h->profile,h->invoke,h->opaque,&r);
 h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;
 if(r.status||!r.returned){h->r->pending=r.pending;halt(h,r.status?r.status:4,r.stop,r.missing,r.width);}
 if(r.stop!=pc+4)halt(h,4,r.stop,r.stop,0);
 return r.value;
}
int vm_sptm_boot_workspace_at_reference(const mapper_bus*b,U image_base,U entry,const U input[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_boot_workspace_result*r){
 (void)ret;if(!r)return 4;memset(r,0,sizeof(*r));H state={.b=b,.r=r,.profile=profile,.invoke=invoke,.opaque=opaque,.base=image_base};H*h=&state;U x[31]={0};if(input)memcpy(x,input,sizeof(x));
 if(!setjmp(h->escape)){
  if(profile!=7&&profile!=8)halt(h,3,entry,profile,0);
  if(entry!=S(73878))halt(h,4,entry,entry,0);
  x[19]=S(677f);U p=required(h,x,sp,S(73888));x[22]=rd(h,S(7388c),p,8);
  p=required(h,x,sp,S(73898));U base=rd(h,S(7389c),p,8),bytes=rd(h,S(7389c),p+8,8);U span=base-x[22]+bytes;
  r->span=span;if(!(span>>14))halt(h,4,S(74b28),S(74b28),0);
  U virt=rd(h,S(738b8),S(58260),8),phys=rd(h,S(738b8),S(58268),8),start=x[22]-phys+virt,end=start+span;
  r->start=start;r->end=end;wr(h,S(738cc),S(59250),start+0x4000);wr(h,S(738d8),S(59218),end);
  if(start&0x3fff)halt(h,4,S(74b48),S(74b48),0);
  if(end&0x3fff)halt(h,4,S(74b60),S(74b60),0);
  x[0]=start;x[1]=span;x[19]=start;x[21]=S(58260);x[22]=S(59000);x[23]=S(59000);x[30]=S(738f4);
  sptm_bzero_result z;vm_sptm_bzero_at_reference(b,h->base,S(6dcb4),x,sp,S(738f4),profile,invoke,opaque,&z);
  r->reads+=z.reads;r->writes+=z.writes;r->actions+=z.actions;
  if(z.status||!z.returned){r->pending=z.pending;halt(h,z.status?z.status:4,z.stop,z.missing,z.width);}
  if(z.stop!=S(738f4))halt(h,4,z.stop,z.stop,0);
  wr(h,S(738f8),S(5b820),start);wr(h,S(73904),S(594e8),start+8);wr(h,S(73910),S(59af0),start+16);
  r->value=z.value;r->stop=S(73914);
 }
 return(int)r->status;
}
int vm_sptm_boot_workspace_reference(const mapper_bus*b,U entry,const U input[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_boot_workspace_result*r){
 return vm_sptm_boot_workspace_at_reference(b,UINT64_C(0xfffffff027000000),entry,input,sp,ret,profile,invoke,opaque,r);
}
int vm_sptm_boot_workspace_state_at_reference(const mapper_bus*b,U image_base,U entry,const U input[31],U input_known_mask,U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_boot_workspace_state*state,sptm_boot_workspace_result*r){
 if(!state||!r)return 4;
 memset(state,0,sizeof(*state));
 int status=vm_sptm_boot_workspace_at_reference(b,image_base,entry,input,sp,ret,profile,invoke,opaque,r);
 if(status||r->stop!=image_base+0x73914)return status;
 /* ADT calls preserveX19..29. Main then definesX19/X21..26 itself.
  * Bzero returns the original destinationX0, preservesX19..29 and SP.
  * The final73908 ADD definesX8. X30 contains helper-signed LR and is
  * deliberately not exported as the raw BL return address. */
 if(input)memcpy(state->x,input,sizeof(state->x));
 state->known_mask=input_known_mask&(((UINT64_C(1)<<30)-1)^((UINT64_C(1)<<19)-1));
 state->x[0]=r->value;state->x[8]=r->start+16;state->x[19]=r->start;
 state->x[21]=image_base+0x58260;
 state->x[22]=state->x[23]=state->x[24]=state->x[25]=image_base+0x59000;
 state->x[26]=image_base+0x5b000;
 const unsigned defined[]={0,8,19,21,22,23,24,25,26};
 for(unsigned i=0;i<sizeof(defined)/sizeof(defined[0]);i++)state->known_mask|=UINT64_C(1)<<defined[i];
 state->sp=sp;state->pc=r->stop;
 return status;
}
