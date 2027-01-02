#include "page_free.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;vm_page_free_result*r;unsigned profile;service_table_invoke_fn invoke;void*opaque;jmp_buf escape;} H;
static void halt(H*h,unsigned s,U pc,U a,U n){h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->escape,1);}
static U get(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(n*8))-1):v;}
static void put(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(n*8))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))halt(h,2,pc,a,n);h->r->writes++;}
static U mrs(H*h,U pc,U word){U v=0;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,8,pc,word,&v))halt(h,3,pc,word,0);h->r->actions++;return v;}
static U cas(H*h,U pc,U address,unsigned width,U expected,U desired,U word){
 if(h->profile!=1)halt(h,3,pc,word,0);
 U old=get(h,pc,address,width);put(h,pc,address,width,old==expected?desired:old);return old;
}
static U call(H*h,U pc,U target,const U a[8],U mask,U ret){
 service_table_call*c=&h->r->pending;*c=(service_table_call){.pc=pc,.target=target,.defined_argument_mask=mask,.return_pc=ret};memcpy(c->arguments,a,8*sizeof(U));
 service_table_callee_result v={.status=4,.stop=target,.missing=target};
 if(target==K(802ca00)||target==K(810736c)){
  vm_page_release_result*z=target==K(802ca00)?&h->r->unlock:&h->r->release;
  if(target==K(802ca00))vm_page_release_unlock_reference(h->b,a[0],a[1],a[2],ret,h->profile,h->invoke,h->opaque,z);
  else vm_page_release_reference(h->b,a[0],a[1],ret,h->profile,h->invoke,h->opaque,z);
  h->r->reads+=z->reads;h->r->writes+=z->writes;h->r->actions+=z->actions;
  v=(service_table_callee_result){.value=z->value,.stop=z->stop,.missing=z->missing,.width=z->width,.status=z->status,.returned=z->returned};
  if(z->status)h->r->pending=z->pending;
 }else if(h->invoke)h->invoke(h->opaque,c,&v);
 if(v.status||!v.returned)halt(h,v.status?v.status:4,v.stop,v.missing,v.width);
 memset(c,0,sizeof(*c));return v.value;
}
static void run(H*h,U page,U remove_hash,U ret){
 vm_page_free_result*r=h->r;U thread=mrs(h,K(810a540),UINT64_C(0xd538d095));r->thread=thread;
 U token=get(h,K(810a544),thread+0x4a0,4),count=get(h,K(810a548),thread+0x1a8,4);r->token=token;
 put(h,K(810a550),thread+0x1a8,4,count+1);U mutex=K(ab81e08);r->mutex=mutex;
 U old=cas(h,K(810a560),mutex,8,0,token|UINT64_C(0x30000000),UINT64_C(0xc8e87ec9));
 if(old){U a[8]={K(ab81e00),thread,1};(void)call(h,K(810a66c),K(802bd98),a,7,K(810a670));}
 r->stage=1;vm_page_free_prepare_queues_reference(h->b,K(810a688),page,1,K(810a574),h->profile,h->invoke,h->opaque,&r->queue);
 r->reads+=r->queue.reads;r->writes+=r->queue.writes;r->actions+=r->queue.actions;
 if(r->queue.status||!r->queue.returned){r->pending=r->queue.pending;halt(h,r->queue.status?r->queue.status:4,r->queue.stop,r->queue.missing,r->queue.width);}
 token=get(h,K(810a574),thread+0x4a0,4);old=cas(h,K(810a57c),mutex,4,token,0,UINT64_C(0x88a2fedf));
 if((uint32_t)old!=(uint32_t)token){U a[8]={K(ab81e00),thread,old};(void)call(h,K(810a680),K(802ca00),a,7,K(810a684));}
 r->stage=2;vm_page_free_prepare_object_reference(h->b,page,remove_hash,K(810a594),h->profile,h->invoke,h->opaque,&r->object);
 r->reads+=r->object.reads;r->writes+=r->object.writes;r->actions+=r->object.actions;
 if(r->object.status||!r->object.returned){r->pending=r->object.pending;halt(h,r->object.status?r->object.status:4,r->object.stop,r->object.missing,r->object.width);}
 r->stage=3;
 if(!(get(h,K(810a594),page+0x2c,1)&0x10)){
  U a[8]={page,0};r->value=call(h,K(810a5b4),K(810736c),a,3,ret);
 }else{
  U lo=get(h,K(810a5bc),K(79d88e0),8),physical;
  if(lo<=page&&get(h,K(810a5cc),K(ab81af0),8)>page){
   U first=get(h,K(810a5ec),K(ab81af8),4);physical=(uint32_t)(((page-lo)>>4)*UINT64_C(0xaaaaaaab)+first);
  }else physical=get(h,K(810a600),page+0x30,4);
  r->physical=physical;
  if((uint32_t)physical==UINT32_C(0xfffffffe)){
   if(h->profile!=1)halt(h,3,K(810a618),UINT64_C(0xb8290108),0);
   U old_count=get(h,K(810a618),K(ab60ed8),4);put(h,K(810a618),K(ab60ed8),4,old_count-1);
  }
  U view=get(h,K(810a620),K(79d6968),8),zone=get(h,K(810a624),view,8),stats=get(h,K(810a624),view+8,8);r->zone=zone;r->stats=stats;
  U size=get(h,K(810a628),zone+0x34,2),sanitize[8]={page,size};
  (void)call(h,K(810a634),K(7fc0c00),sanitize,3,K(810a638));
  U release[8]={zone,stats,page,size};r->value=call(h,K(810a658),K(808838c),release,15,ret);
 }
 r->stage=4;r->stop=ret;r->returned=1;
}
int vm_page_free_reference(const mapper_bus*b,U page,U remove_hash,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,vm_page_free_result*out){
 if(!out)return 4;
 memset(out,0,sizeof(*out));out->page=page;H h={.b=b,.r=out,.profile=profile,.invoke=invoke,.opaque=opaque};if(!setjmp(h.escape))run(&h,page,remove_hash,ret);return(int)out->status;
}
