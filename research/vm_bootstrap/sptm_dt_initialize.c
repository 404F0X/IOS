/* Actual72924 root publication, directory lookup and serialized phase writer. */
#include "sptm_dt_initialize.h"
#include "sptm_io_ranges.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define S(x) (h.base+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;sptm_dt_initialize_result*r;service_table_invoke_fn invoke;void*opaque;U base;jmp_buf escape;} H;
static void halt(H*h,unsigned status,U pc,U a,U n){h->r->status=status;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->escape,1);}
static U rd(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);h->r->reads++;return n==4?(U)(unsigned)v:v;}
static void wr(H*h,U pc,U a,U v){if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,8,v))halt(h,2,pc,a,8);h->r->writes++;}
static void pending_args(H*h,U pc,U target,const U args[8],unsigned mask){service_table_call*c=&h->r->pending;*c=(service_table_call){.pc=pc,.target=target,.return_pc=pc+4,.defined_argument_mask=mask};memcpy(c->arguments,args,8*sizeof(U));service_table_callee_result r={.status=4,.stop=target,.missing=target};if(h->invoke)h->invoke(h->opaque,c,&r);halt(h,r.status?r.status:4,r.stop?r.stop:target,r.missing?r.missing:target,r.width);}
static void pending(H*h,U pc,U target,U arg,unsigned mask){U args[8]={arg};pending_args(h,pc,target,args,mask);}
static U pauth(H*h,unsigned kind,U pc,U word,U operand,U sp){U out=sp;h->r->actions++;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,kind,pc,operand,&out))halt(h,3,pc,word,0);return out;}
int vm_sptm_dt_initialize_reference(const mapper_bus*b,U entry,const U input[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_dt_initialize_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));H h={.b=b,.r=r,.invoke=invoke,.opaque=opaque,.base=entry-0x72924};U x[31]={0};if(input)memcpy(x,input,sizeof(x));
 if(!setjmp(h.escape)){
  if(profile!=7&&profile!=8)halt(&h,3,entry,profile,0);
  U local=sp-0x30;
  if(profile==8){x[30]=pauth(&h,17,S(72924),0xd503237f,x[30],sp);wr(&h,S(7292c),local+0x20,x[29]);wr(&h,S(7292c),local+0x28,x[30]);}
  U root=rd(&h,S(7293c),S(582b8),8),length=rd(&h,S(72940),S(582c0),4);r->root=root;r->length=length;
  if(root+length<root)pending(&h,S(729f4),S(79418),0,0);
  U wrapper=rd(&h,S(72950),S(589a0),8);r->wrapper=wrapper;wr(&h,S(72954),wrapper,root);wr(&h,S(72954),wrapper+8,length);
  x[0]=rd(&h,S(72958),S(589a0),8);x[1]=0;x[2]=S(6b74);x[3]=S(586f8);x[8]=length;x[9]=root;x[10]=S(58000);x[11]=wrapper;x[29]=local+0x20;x[30]=S(72974);
  sptm_io_ranges_result q;vm_sptm_io_ranges_at_reference(b,h.base,S(72440),x,local,S(72974),profile,invoke,opaque,&q);r->reads+=q.reads;r->writes+=q.writes;r->actions+=q.actions;
  if(q.status||!q.returned){r->pending=q.pending;halt(&h,q.status?q.status:4,q.stop,q.missing,q.width);}
  if(q.stop!=S(72974))halt(&h,4,q.stop,q.stop,0);
  r->value=q.value;
  if((unsigned)q.value!=1){wr(&h,S(729bc),local,q.value);pending(&h,S(729c8),S(94a84),S(6b86),1);}
  U node=rd(&h,S(72980),S(586f8),8);r->node=node;if(!node)pending(&h,S(729d4),S(94a84),S(6b1e),1);
  U phase=rd(&h,S(72990),S(a53f8),8),operand=phase&2?4:2;r->phase_operand=operand;
  U old=rd(&h,S(729a4),S(a53f8),8);r->old_phase=old;wr(&h,S(729a4),S(a53f8),old|operand);r->phase=old|operand;
  if(old&operand){wr(&h,S(729e0),local+8,old);wr(&h,S(729e0),local+16,operand);wr(&h,S(729e4),local,S(cb91));pending(&h,S(729f0),S(94a84),S(cb43),1);}
  if(profile==8){(void)rd(&h,S(729b0),local+0x20,8);U signed_lr=rd(&h,S(729b0),local+0x28,8);r->stop=pauth(&h,18,S(729b8),0xd65f0fff,signed_lr,sp);if(r->stop!=ret)halt(&h,4,r->stop,r->stop,0);}
  else r->stop=ret;
  r->returned=1;
 }
 return(int)r->status;
}
